#!/usr/bin/env python3
"""Mount or update this EDP exchange volume on macOS."""

from contextlib import contextmanager
import fcntl
import getpass
import hashlib
import os
from pathlib import Path
import plistlib
import pwd
import re
import secrets
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import warnings

from cheroot.wsgi import Server
from dissect.ntfs import NTFS
from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE
from dissect.ntfs.exceptions import Error as NTFSError, FileNotFoundError as NTFSNotFound
from wsgidav.dav_provider import DAVCollection, DAVNonCollection, DAVProvider
from wsgidav.fs_dav_provider import FilesystemProvider
from wsgidav.wsgidav_app import WsgiDAVApp

from edp_read import DEVICE_NAME, DISK_BYTES, ExchangeStream, open_source, parse_header, read_ntfs_boot, unlock
from edp_overlay import Overlay, put_mounted_file
from edp_write import Workspace, mount_work_image, volume_flags

MOUNT_POINT = Path('/Volumes/交换区')
HERE = Path(__file__).resolve().parent


def usb_candidates():
    listing = subprocess.check_output(['/usr/sbin/diskutil', 'list', '-plist', 'external', 'physical'])
    disks = plistlib.loads(listing)['AllDisksAndPartitions']
    matches = []
    for disk in disks:
        name = disk.get('DeviceIdentifier', '')
        if disk.get('Size') != DISK_BYTES or not re.fullmatch(r'disk\d+', name):
            continue
        result = subprocess.run(['/usr/sbin/diskutil', 'info', '-plist', name], capture_output=True)
        if result.returncode == 0 and plistlib.loads(result.stdout).get('MediaName') == DEVICE_NAME:
            matches.append('/dev/r' + name)
    return matches


class LockedContent:
    def __init__(self, file, lock):
        self.file = file
        self.lock = lock

    def seek(self, offset):
        with self.lock:
            return self.file.seek(offset)

    def read(self, size):
        with self.lock:
            return self.file.read(size)

    def close(self):
        with self.lock:
            self.file.close()


class NTFSResource:
    def __init__(self, path, environ, record):
        super().__init__(path, environ)
        self.record = record

    def get_creation_date(self):
        with self.provider.lock:
            return self.record.attributes[ATTRIBUTE_TYPE_CODE.STANDARD_INFORMATION].creation_time.timestamp()

    def get_last_modified(self):
        with self.provider.lock:
            return self.record.attributes[ATTRIBUTE_TYPE_CODE.STANDARD_INFORMATION].last_modification_time.timestamp()


class FileResource(NTFSResource, DAVNonCollection):
    def get_content_length(self):
        with self.provider.lock:
            return self.record.size()

    def get_content(self):
        with self.provider.lock:
            return LockedContent(self.record.open(), self.provider.lock)

    def support_etag(self):
        return True

    def support_ranges(self):
        return True

    def get_etag(self):
        identifier = f'{self.record.segment}:{self.get_last_modified()}:{self.get_content_length()}'
        return hashlib.sha256(identifier.encode()).hexdigest()


class DirectoryResource(NTFSResource, DAVCollection):
    def get_member_names(self):
        with self.provider.lock:
            return [
                name for name, entry in self.record.listdir(ignore_dos=True).items()
                if name not in ('.', '..') and self.provider.visible(entry.dereference())
            ]


class ExchangeProvider(DAVProvider):
    def __init__(self, fs):
        super().__init__()
        self.fs = fs
        self.lock = threading.RLock()

    def is_readonly(self):
        return True

    @staticmethod
    def visible(record):
        return record.segment >= 24 and not record.is_reparse_point()

    def get_resource_inst(self, path, environ):
        with self.lock:
            record = self.fs.mft.root
            try:
                for part in filter(None, path.split('/')):
                    if part in ('.', '..') or any(c in part for c in ('\\', ':', '\0')) or not record.is_dir():
                        return None
                    record = record.get(part)
                    if not self.visible(record):
                        return None
            except (NTFSNotFound, NotADirectoryError):
                return None
            resource = DirectoryResource if record.is_dir() else FileResource
            return resource(path, environ, record)


class DavServer(Server):
    def error_log(self, msg, level=20, traceback=False):
        # Leave URLs and NTFS filenames out of diagnostics.
        if level >= 40:
            print('本机文件服务遇到请求错误。', file=sys.stderr)


def make_dav_server(fs, *, writable=False):
    share = '/' + secrets.token_hex(32)
    provider = FilesystemProvider(str(fs), readonly=False) if writable else ExchangeProvider(fs)
    app = WsgiDAVApp({
        'provider_mapping': {share: provider},
        'simple_dc': {'user_mapping': {'*': True}},
        'dir_browser': {'enable': False},
        'property_manager': False,
        'lock_storage': writable,
        'logging': {'enable': False},
        'verbose': 0,
    })

    def local_share_only(environ, start_response):
        path = environ.get('PATH_INFO', '')
        if path != share and not path.startswith(share + '/'):
            start_response('404 Not Found', [('Content-Length', '0')])
            return [b'']
        methods = ('OPTIONS', 'PROPFIND', 'GET', 'HEAD')
        if writable:
            methods += ('LOCK', 'UNLOCK', 'PUT', 'DELETE', 'MKCOL', 'MOVE', 'COPY')
        if environ['REQUEST_METHOD'] not in methods:
            start_response('405 Method Not Allowed', [('Content-Length', '0')])
            return [b'']
        return app(environ, start_response)

    server = DavServer(('127.0.0.1', 0), local_share_only, numthreads=4, timeout=15)
    server.prepare()
    url = f'http://127.0.0.1:{server.socket.getsockname()[1]}{share}/'
    return server, url


def device_node_id(path):
    node = os.stat(path)
    return node.st_rdev, node.st_ino, node.st_ctime_ns


def mount_fs(fs, source, mount_point, stop, *, writable=False):
    initial_device = device_node_id(source) if source else None
    server, url = make_dav_server(fs, writable=writable)
    thread = threading.Thread(target=server.serve, daemon=True)
    thread.start()
    mounted = False
    try:
        options = 'nodev,nosuid,noexec' if writable else 'rdonly,nodev,nosuid,noexec'
        attach = subprocess.run([
            '/sbin/mount_webdav', '-S', '-v', '交换区', '-o', options,
            url, str(mount_point),
        ], capture_output=True, text=True, timeout=40)
        if attach.returncode:
            diagnostic = attach.stderr.replace(url, '[本机 WebDAV]').strip()
            raise OSError(f'系统挂载失败（{attach.returncode}）{diagnostic}')
        mounted = True
        mode = '读写工作区' if writable else '只读'
        print(f'已挂载 {mount_point}（{mode}）。编辑完请在 Finder 中弹出，或按 Control-C 卸载。', flush=True)
        subprocess.run(['/usr/bin/open', str(mount_point)], check=False)
        while not stop.wait(2):
            if not os.path.ismount(mount_point):
                mounted = False
                break
            if source:
                try:
                    present = device_node_id(source) == initial_device
                except FileNotFoundError:
                    present = False
                if not present:
                    print('U 盘已拔出，正在卸载交换区。', flush=True)
                    break
    finally:
        if mounted and os.path.ismount(mount_point):
            result = subprocess.run(['/sbin/umount', str(mount_point)], check=False)
            if result.returncode:
                if writable:
                    print('文件仍在使用，保留本机工作区。', file=sys.stderr)
                else:
                    print('有文件正在使用，正在强制断开只读卷。', file=sys.stderr)
                    subprocess.run(['/sbin/umount', '-f', str(mount_point)], check=False)
        server.stop()
        thread.join(timeout=5)
    if writable and os.path.ismount(mount_point):
        raise OSError('读写工作区没有正常卸载，停止写回')


def read_and_mount(fd, source, mount_point, operation):
    header = os.pread(fd, 32768, 0)
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        exchange = parse_header(header)
        key = unlock(exchange, getpass.getpass('交换区口令（区分大小写）: '))
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda *_: stop.set())
    if operation:
        storage = Path.home() / 'Library' / 'Application Support' / 'edp-exchange-write'
        storage.mkdir(mode=0o700, parents=True, exist_ok=True)
        if storage.stat().st_uid != os.geteuid() or storage.stat().st_mode & 0o077:
            raise OSError('本机写入工作区目录必须仅由当前用户访问')
        identity = hashlib.sha256(header).hexdigest()
        overlay = Overlay(fd, exchange, key, identity, storage)
        command = operation[0]
        streamed = command in ('--write', '--put-thin') or (
            command == '--save' and (overlay.db.exists() or overlay.tx.path.exists())
        )
        if streamed:
            workspace = overlay
            if overlay.initialize():
                print('上次写回已完成，本次已重新校验设备。', flush=True)
                if command == '--save':
                    return
            if command == '--save' and not overlay.has_changes():
                raise OSError('该 U 盘没有待保存的按需工作区')
        else:
            probe = find_ntfs_tool('ntfs-3g.probe', 'EDP_NTFS_PROBE', required=False)
            workspace = Workspace(fd, exchange, key, identity, storage, ntfs_probe=probe)
            workspace.prepare(resume_only=command in ('--save', '--save-image'))
        if command in ('--save', '--save-image'):
            count = workspace.commit()
            print(f'写回完成，{count} 个变更区间已回读校验。')
            return
        if streamed:
            with ExchangeStream(fd, DISK_BYTES, exchange, key) as original:
                read_ntfs_boot(original)
                volume_flags(NTFS(original))
            print('按需读取交换区，仅在本机暂存变更扇区。', flush=True)
            with overlay.mount_session() as device_socket:
                env = dict(os.environ, EDP_BLOCK_SOCKET=str(device_socket))
                with mount_work_image(overlay, operation[1], backend=operation[2], env=env) as point:
                    if command == '--put-thin':
                        put_mounted_file(point, *operation[3:])
                    else:
                        mount_fs(point, source, mount_point, stop, writable=True)
        elif command == '--put':
            workspace.put_file(*operation[1:])
        else:
            with mount_work_image(workspace, operation[1]) as point:
                mount_fs(point, source, mount_point, stop, writable=True)
        choice = input('编辑已保留在本机。输入 s 保存到 U 盘，d 放弃，直接回车保留: ').strip().lower()
        if choice == 's':
            count = workspace.commit()
            print(f'写回完成，{count} 个变更区间已回读校验。')
        elif choice == 'd':
            workspace.discard()
        return
    with ExchangeStream(fd, DISK_BYTES, exchange, key) as stream:
        read_ntfs_boot(stream)
        mount_fs(NTFS(stream), source, mount_point, stop)


def cleanup_mount_dir(mount_point, directory):
    if not os.path.ismount(mount_point):
        try:
            current = mount_point.lstat()
            if (current.st_dev, current.st_ino) == directory:
                mount_point.rmdir()
        except FileNotFoundError:
            pass


@contextmanager
def create_mount_point(enabled, uid, gid):
    if not enabled:
        yield
        return
    try:
        MOUNT_POINT.mkdir(mode=0o700)
    except FileExistsError as error:
        raise OSError(f'{MOUNT_POINT} 已存在，请先弹出该卷。') from error
    point_stat = MOUNT_POINT.lstat()
    directory = (point_stat.st_dev, point_stat.st_ino)
    try:
        os.chown(MOUNT_POINT, uid, gid)
        yield
    finally:
        cleanup_mount_dir(MOUNT_POINT, directory)


def mount_from_terminal(source, operation):
    if os.geteuid() != 0:
        raise OSError('请通过挂载入口运行，原始 U 盘需要 sudo 读取。')
    uid, gid = int(os.environ.get('SUDO_UID', 0)), int(os.environ.get('SUDO_GID', 0))
    if not uid or not gid:
        raise OSError('请从普通用户的终端通过 sudo 启动。')
    if source not in usb_candidates():
        raise OSError('未找到匹配容量的外置 U 盘。')
    fd, _ = open_source(source)
    restore_boot = False
    disk = source.replace('/dev/r', '/dev/', 1)
    partition = disk + 's1'
    try:
        header = os.pread(fd, 32768, 0)
        parse_header(header)
        if operation:
            initial_device = device_node_id(source)
            part_info = plistlib.loads(subprocess.check_output(['/usr/sbin/diskutil', 'info', '-plist', partition]))
            os.close(fd)
            fd = None
            subprocess.run(['/usr/sbin/diskutil', 'unmountDisk', disk], check=True)
            restore_boot = bool(part_info.get('MountPoint'))
            fd, _ = open_source(source, writable=True)
            if os.pread(fd, 32768, 0) != header:
                raise OSError('打开可写设备前 U 盘发生变化')
        with create_mount_point(not operation or operation[0] in ('--write', '--write-image'), uid, gid):
            account = pwd.getpwuid(uid)
            command = [sys.executable, '-E', '-s', str(HERE / 'edp_mount.py'), '--serve-fd', str(fd), source, *operation]
            process = subprocess.Popen(
                command,
                user=uid, group=gid, extra_groups=(),
                env={'HOME': account.pw_dir, 'USER': account.pw_name, 'LOGNAME': account.pw_name,
                     'LANG': 'en_US.UTF-8', 'PATH': '/usr/bin:/bin:/usr/sbin:/sbin'},
                pass_fds=(fd,),
            )

            def forward(received, _frame):
                if process.poll() is None:
                    process.send_signal(received)

            for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                signal.signal(sig, forward)
            os.close(fd)
            fd = None
            return process.wait()
    finally:
        if fd is not None:
            os.close(fd)
        if restore_boot:
            try:
                same_device = device_node_id(source) == initial_device
            except FileNotFoundError:
                same_device = False
            if same_device:
                subprocess.run(['/usr/sbin/diskutil', 'mount', partition], check=False)


def find_ntfs_tool(name, override, *, required=True):
    paths = os.pathsep.join((os.environ.get('PATH', ''), str(HERE / '.ntfs-tools' / 'bin'),
                             '/opt/homebrew/bin', '/opt/homebrew/sbin',
                             '/usr/local/bin', '/usr/local/sbin', '/opt/local/bin', '/opt/local/sbin'))
    tool = shutil.which(os.environ.get(override, name), path=paths)
    if not tool:
        if required:
            raise OSError(f'写入模式需要 {name}，请查看 README 的安装说明')
        return None
    return str(Path(tool).resolve())


def interactive(watch, operation):
    # A per-user advisory lock covers the sudo prompt and the mounting session.
    state = Path.home() / 'Library' / 'Caches' / 'edp-exchange-mount'
    state.mkdir(mode=0o700, exist_ok=True)
    with (state / 'session.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print('交换区挂载或插盘监听已经在运行。')
            return 0
        mounted_candidates = set()
        if watch:
            print('等待匹配的 U 盘。重新插入后会提示解锁。按 Control-C 结束监听。', flush=True)
        while True:
            candidates = usb_candidates()
            if len(candidates) > 1:
                raise OSError('有多个同型号及容量的外置盘，请先只保留这支 U 盘。')
            present = set(candidates)
            mounted_candidates.intersection_update(present)
            if candidates and not mounted_candidates:
                command = ['/usr/bin/sudo', sys.executable, '-E', '-s', str(HERE / 'edp_mount.py'),
                           '--root', candidates[0], *operation]
                result = subprocess.run(command, check=False)
                if not watch:
                    return result.returncode
                mounted_candidates = present
            elif not watch:
                raise OSError('未检测到匹配的 U 盘，请先插入。')
            time.sleep(2)


def main(args):
    if args[:1] == ['--root'] and len(args) >= 2:
        validate_operation(args[2:])
        return mount_from_terminal(args[1], args[2:])
    if args[:1] == ['--serve-fd'] and len(args) >= 3:
        validate_operation(args[3:])
        fd = int(args[1])
        if os.geteuid() == 0 or not stat.S_ISCHR(os.fstat(fd).st_mode):
            raise OSError('本机文件服务需要普通用户和原始设备句柄。')
        expected = os.O_RDWR if len(args) > 3 else os.O_RDONLY
        if fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != expected:
            raise OSError('设备句柄的访问模式与所选功能不匹配。')
        try:
            read_and_mount(fd, args[2], MOUNT_POINT, args[3:])
        finally:
            os.close(fd)
        return 0
    if args in (['--save'], ['--save-image']):
        return interactive(False, args)
    if args[:1] == ['--put'] and len(args) == 3:
        source = Path(args[1]).resolve(strict=True)
        target = args[2]
        if not source.is_file() or not target.startswith('/'):
            raise ValueError('请指定本机普通文件及以 / 开头的 NTFS 目标路径')
        if any(not part or part in ('.', '..') or any(c in part for c in '\\:*?"<>|\0')
               for part in target[1:].split('/')):
            raise ValueError('NTFS 目标路径包含不受支持的名称')
        bridge = find_ntfs_tool('ntfs-3g-edp', 'EDP_NTFS_BRIDGE', required=False)
        if bridge:
            return interactive(False, ['--put-thin', bridge, macfuse_backend(), str(source), target])
        return interactive(False, ['--put', find_ntfs_tool('ntfscp', 'EDP_NTFS_COPY'), str(source), target])
    if (any(arg not in ('--watch', '--write', '--write-image') for arg in args)
            or len(args) != len(set(args)) or {'--write', '--write-image'} <= set(args)):
        raise ValueError('用法：edp_mount.py [--watch] [--write | --write-image]、--put LOCAL /NTFS/PATH 或 --save')
    operation = []
    if '--write' in args:
        bridge = find_ntfs_tool('ntfs-3g-edp', 'EDP_NTFS_BRIDGE', required=False)
        if not bridge:
            raise OSError('未找到按需 NTFS-3G 驱动，请先在工具目录运行 ./build-ntfs-bridge.sh')
        operation = ['--write', bridge, macfuse_backend()]
    elif '--write-image' in args:
        operation = ['--write-image', find_ntfs_tool('ntfs-3g', 'EDP_NTFS_DRIVER')]
    return interactive('--watch' in args, operation)


def validate_operation(args):
    sizes = {'--save': 1, '--save-image': 1, '--write': 3, '--write-image': 2, '--put': 4, '--put-thin': 5}
    if args and sizes.get(args[0]) != len(args):
        raise ValueError('写入操作参数无效')
    if args and args[0] in ('--write', '--put-thin') and args[2] not in ('kernel', 'fskit'):
        raise ValueError('macFUSE 后端参数无效')


def macfuse_backend():
    local = HERE / '.ntfs-tools' / 'macfuse-backend'
    default = local.read_text().strip() if local.is_file() else 'fskit'
    backend = os.environ.get('EDP_MACFUSE_BACKEND', default)
    if backend not in ('fskit', 'kernel'):
        raise ValueError('EDP_MACFUSE_BACKEND 必须是 fskit 或 kernel')
    return backend


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)
    except (EOFError, getpass.GetPassWarning):
        sys.exit('请在终端交互输入交换区口令。')
    except (OSError, ValueError, NTFSError, sqlite3.Error, subprocess.SubprocessError) as error:
        sys.exit(f'挂载失败：{error}')
