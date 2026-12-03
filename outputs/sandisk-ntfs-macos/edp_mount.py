#!/usr/bin/env python3
"""Mount this EDP exchange volume via the macOS read-only WebDAV client."""

import fcntl
import getpass
import hashlib
import os
from pathlib import Path
import plistlib
import pwd
import re
import secrets
import signal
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
from wsgidav.wsgidav_app import WsgiDAVApp

from edp_read import DEVICE_NAME, DISK_BYTES, ExchangeStream, open_source, parse_header, read_ntfs_boot, unlock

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


def make_dav_server(fs):
    share = '/' + secrets.token_hex(32)
    app = WsgiDAVApp({
        'provider_mapping': {share: ExchangeProvider(fs)},
        'simple_dc': {'user_mapping': {'*': True}},
        'dir_browser': {'enable': False},
        'property_manager': False,
        'lock_storage': False,
        'logging': {'enable': False},
        'verbose': 0,
    })

    def local_share_only(environ, start_response):
        path = environ.get('PATH_INFO', '')
        if path != share and not path.startswith(share + '/'):
            start_response('404 Not Found', [('Content-Length', '0')])
            return [b'']
        if environ['REQUEST_METHOD'] not in ('OPTIONS', 'PROPFIND', 'GET', 'HEAD'):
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


def mount_fs(fs, source, mount_point, stop):
    initial_device = device_node_id(source) if source else None
    server, url = make_dav_server(fs)
    thread = threading.Thread(target=server.serve, daemon=True)
    thread.start()
    mounted = False
    try:
        attach = subprocess.run([
            '/sbin/mount_webdav', '-S', '-v', '交换区', '-o', 'rdonly,nodev,nosuid,noexec',
            url, str(mount_point),
        ], capture_output=True, text=True, timeout=40)
        if attach.returncode:
            diagnostic = attach.stderr.replace(url, '[本机 WebDAV]').strip()
            raise OSError(f'系统挂载失败（{attach.returncode}）{diagnostic}')
        mounted = True
        print(f'已只读挂载 {mount_point}。在 Finder 中弹出，或按 Control-C 卸载。', flush=True)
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
                print('有文件正在使用，正在强制断开只读卷。', file=sys.stderr)
                subprocess.run(['/sbin/umount', '-f', str(mount_point)], check=False)
        server.stop()
        thread.join(timeout=5)


def read_and_mount(fd, source, mount_point):
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        exchange = parse_header(os.pread(fd, 32768, 0))
        key = unlock(exchange, getpass.getpass('交换区口令（区分大小写）: '))
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda *_: stop.set())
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


def mount_from_terminal(source):
    if os.geteuid() != 0:
        raise OSError('请通过挂载入口运行，原始 U 盘需要 sudo 读取。')
    uid, gid = int(os.environ.get('SUDO_UID', 0)), int(os.environ.get('SUDO_GID', 0))
    if not uid or not gid:
        raise OSError('请从普通用户的终端通过 sudo 启动。')
    if source not in usb_candidates():
        raise OSError('未找到匹配容量的外置 U 盘。')
    fd, _ = open_source(source)
    try:
        parse_header(os.pread(fd, 32768, 0))
        try:
            MOUNT_POINT.mkdir(mode=0o700)
        except FileExistsError as error:
            raise OSError(f'{MOUNT_POINT} 已存在，请先弹出该卷。') from error
        point_stat = MOUNT_POINT.lstat()
        directory = (point_stat.st_dev, point_stat.st_ino)
        try:
            os.chown(MOUNT_POINT, uid, gid)
            account = pwd.getpwuid(uid)
            process = subprocess.Popen(
                [sys.executable, '-E', '-s', str(HERE / 'edp_mount.py'), '--serve-fd', str(fd), source],
                user=uid, group=gid, extra_groups=(),
                env={'HOME': account.pw_dir, 'USER': account.pw_name, 'LOGNAME': account.pw_name,
                     'PATH': '/usr/bin:/bin:/usr/sbin:/sbin'},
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
            cleanup_mount_dir(MOUNT_POINT, directory)
    finally:
        if fd is not None:
            os.close(fd)


def interactive(watch):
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
                command = ['/usr/bin/sudo', sys.executable, '-E', '-s', str(HERE / 'edp_mount.py'), '--root', candidates[0]]
                result = subprocess.run(command, check=False)
                if not watch:
                    return result.returncode
                mounted_candidates = present
            elif not watch:
                raise OSError('未检测到匹配的 U 盘，请先插入。')
            time.sleep(2)


def main(args):
    if args[:1] == ['--root'] and len(args) == 2:
        return mount_from_terminal(args[1])
    if args[:1] == ['--serve-fd'] and len(args) == 3:
        fd = int(args[1])
        if os.geteuid() == 0 or not stat.S_ISCHR(os.fstat(fd).st_mode):
            raise OSError('本机文件服务需要普通用户和原始设备的只读句柄。')
        if fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY:
            raise OSError('设备句柄必须是只读的。')
        try:
            read_and_mount(fd, args[2], MOUNT_POINT)
        finally:
            os.close(fd)
        return 0
    if args not in ([], ['--watch']):
        raise ValueError('用法：edp_mount.py [--watch]')
    return interactive(bool(args))


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)
    except (EOFError, getpass.GetPassWarning):
        sys.exit('请在终端交互输入交换区口令。')
    except (OSError, ValueError, NTFSError, subprocess.SubprocessError) as error:
        sys.exit(f'挂载失败：{error}')
