"""Stage NTFS edits on an APFS clone and commit verified EDP ciphertext changes."""

from contextlib import closing, contextmanager
from dataclasses import dataclass
import fcntl
import os
import re
import shutil
import sqlite3
import stat
import subprocess
from tempfile import TemporaryDirectory
import time

from dissect.ntfs import NTFS
from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE
from dissect.ntfs.exceptions import FileNotFoundError as NTFSNotFound

from edp_read import CHUNK, ExchangeStream, FormatError, SECTOR, read_ntfs_boot, sm4_cipher

# Darwin <sys/disk.h>: _IO('d', 22). Flush the USB device's write cache.
DKIOCSYNCHRONIZECACHE = 0x20006416
NTFS_DIRTY = 0x0001
NTFS_CHECK_IN_PROGRESS = 0x4000


def read_at(fd, size, offset):
    data = os.pread(fd, size, offset)
    if len(data) != size:
        raise OSError(f'短读，磁盘偏移 {offset}')
    return data


def write_at(fd, data, offset):
    if os.pwrite(fd, data, offset) != len(data):
        raise OSError(f'短写，磁盘偏移 {offset}')


def flush_device(fd):
    if stat.S_ISCHR(os.fstat(fd).st_mode):
        fcntl.ioctl(fd, DKIOCSYNCHRONIZECACHE)
    else:
        os.fsync(fd)


def crypt(cipher, data, *, encrypt):
    context = cipher.encryptor() if encrypt else cipher.decryptor()
    return context.update(data) + context.finalize()


def merge_ranges(ranges):
    end = 0
    start = None
    for left, right in sorted(ranges):
        if left > end and start is not None:
            yield start, end
            start = None
        if start is None:
            start = left
        end = max(right, end)
    if start is not None:
        yield start, end


def bitmap_ranges(bitmap, clusters):
    # NTFS bits are LSB-first. Fast-path long runs of full bytes.
    for match in re.finditer(rb'\xff+|[^\x00\xff]+', bitmap):
        base = match.start() * 8
        if match[0][0] == 0xFF:
            yield base, min(match.end() * 8, clusters)
            continue
        for index, byte in enumerate(match[0]):
            for bit in range(8):
                cluster = base + index * 8 + bit
                if cluster < clusters and byte & (1 << bit):
                    yield cluster, cluster + 1


def subtract_ranges(ranges, exclusions):
    other = iter(exclusions)
    cut = next(other, None)
    for left, right in ranges:
        while cut is not None and cut[0] < right:
            if cut[1] <= left:
                cut = next(other, None)
                continue
            if cut[0] > left:
                yield left, cut[0]
            left = max(left, cut[1])
            if left >= right:
                break
            cut = next(other, None)
        if left < right:
            yield left, right


def chunks(ranges):
    for left, right in ranges:
        for offset in range(left, right, CHUNK):
            yield offset, min(CHUNK, right - offset)


@dataclass(frozen=True)
class Layout:
    geometry: tuple
    ranges: list
    flags: int

    @property
    def dirty(self):
        return bool(self.flags & NTFS_DIRTY)


def volume_flags(fs):
    volume_info = fs.mft.get(3).attributes[ATTRIBUTE_TYPE_CODE.VOLUME_INFORMATION].data()
    if len(volume_info) < 12:
        raise FormatError('NTFS 卷标志记录不完整')
    flags = int.from_bytes(volume_info[10:12], 'little')
    if flags & NTFS_CHECK_IN_PROGRESS:
        raise FormatError('NTFS 标记为正在执行 CHKDSK，请在 Windows 完成检查并安全弹出')
    return flags


def ntfs_layout(stream, partition_size):
    fs = NTFS(stream)
    flags = volume_flags(fs)
    boot = fs.boot_sector
    count = boot.NumberSectors
    cluster_size = fs.cluster_size
    logical_size = (count + 1) * SECTOR
    if fs.sector_size != SECTOR or not 16 * SECTOR <= logical_size <= partition_size:
        raise FormatError('NTFS 卷大小超出交换区')
    clusters = count * SECTOR // cluster_size
    bitmap_size = (clusters + 7) // 8
    # MFT system record 6 is the unnamed data stream for $Bitmap.
    with fs.mft.get(6).open() as bitmap_file:
        bitmap = bitmap_file.read(bitmap_size)
    if len(bitmap) != bitmap_size:
        raise FormatError('NTFS 分配位图不完整')
    ranges = [(0, 16 * SECTOR), (count * SECTOR, logical_size)]
    ranges.extend((left * cluster_size, right * cluster_size)
                  for left, right in bitmap_ranges(bitmap, clusters) if left < right)
    info = (count, cluster_size, fs.serial, boot.MftStartLcn, boot.Mft2StartLcn)
    return Layout(info, list(merge_ranges(ranges)), flags)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def verify_readback(fd, offset, expected):
    if read_at(fd, len(expected), offset) != expected:
        raise OSError(f'回读校验失败，磁盘偏移 {offset}')


class Transaction:
    def __init__(self, path, fd, exchange, identity):
        self.path = path
        self.fd = fd
        self.start = exchange.lba * SECTOR
        self.stop = self.start + exchange.size
        self.identity = identity

    def open(self):
        conn = sqlite3.connect(self.path)
        conn.execute('PRAGMA synchronous=FULL')
        conn.execute('PRAGMA fullfsync=ON')
        return conn

    def remove(self):
        self.path.unlink()
        sync_directory(self.path.parent)

    def apply(self, conn, *, rollback):
        command = 'SELECT offset, original, updated FROM sectors ORDER BY offset'
        for offset, original, updated in conn.execute(command):
            if (not original or len(original) != len(updated) or len(original) > CHUNK
                    or not self.start <= offset < self.stop or offset + len(original) > self.stop
                    or offset % SECTOR or len(original) % SECTOR):
                raise FormatError('写回日志的目标范围无效')
            current = read_at(self.fd, len(original), offset)
            expected = original if rollback else updated
            if current == expected:
                continue
            if rollback:
                # Power loss can leave a mix of old and new sectors within one write.
                for i in range(0, len(original), SECTOR):
                    s = slice(i, i + SECTOR)
                    if current[s] not in (original[s], updated[s]):
                        raise OSError(f'盘面与恢复日志不符，偏移 {offset + i}')
            elif current != original:
                raise OSError(f'准备写回后原盘出现变化，偏移 {offset}')
            write_at(self.fd, expected, offset)
        flush_device(self.fd)
        column = 'original' if rollback else 'updated'
        for offset, expected in conn.execute(f'SELECT offset, {column} FROM sectors ORDER BY offset'):
            verify_readback(self.fd, offset, expected)

    def recover(self):
        if not self.path.exists():
            return False
        with closing(self.open()) as conn:
            identity, state = conn.execute('SELECT identity, state FROM transaction_state').fetchone()
            if identity != self.identity:
                raise OSError('恢复日志与当前 U 盘不匹配')
            if state == 'pending':
                self.apply(conn, rollback=True)
            elif state == 'committed':
                for offset, expected in conn.execute('SELECT offset, updated FROM sectors ORDER BY offset'):
                    verify_readback(self.fd, offset, expected)
            else:
                raise FormatError('写回日志状态无效')
        if state == 'pending':
            self.remove()
        return state == 'committed'

    def save(self, changes):
        if self.path.exists():
            raise OSError('存在待恢复的写回日志')
        draft = self.path.with_suffix('.draft')
        draft.unlink(missing_ok=True)
        # No device writes may occur until the complete log is committed and renamed.
        try:
            fd = os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
            with closing(sqlite3.connect(draft)) as conn:
                conn.execute('PRAGMA synchronous=FULL')
                conn.execute('PRAGMA fullfsync=ON')
                conn.execute('CREATE TABLE transaction_state(identity TEXT, state TEXT)')
                conn.execute('CREATE TABLE sectors(offset INTEGER PRIMARY KEY, original BLOB, updated BLOB)')
                conn.execute('INSERT INTO transaction_state VALUES (?, ?)', (self.identity, 'pending'))
                conn.executemany('INSERT INTO sectors VALUES (?, ?, ?)', changes)
                count = conn.execute('SELECT COUNT(*) FROM sectors').fetchone()[0]
                conn.commit()
            if not count:
                return 0
            draft.rename(self.path)
            sync_directory(self.path.parent)
        finally:
            draft.unlink(missing_ok=True)
        try:
            with closing(self.open()) as conn:
                self.apply(conn, rollback=False)
                conn.execute("UPDATE transaction_state SET state = 'committed'")
                conn.commit()
        except BaseException:
            # A failed rollback leaves the durable ciphertext journal for the next session.
            self.recover()
            raise
        return count


class Workspace:
    def __init__(self, fd, exchange, key, identity, storage, *, ntfs_probe=None):
        self.fd = fd
        self.exchange = exchange
        self.key = key
        self.ntfs_probe = ntfs_probe
        self.cipher = sm4_cipher(key)
        self.path = storage / identity
        self.path.mkdir(mode=0o700, exist_ok=True)
        self.base = self.path / 'baseline.img'
        self.work = self.path / 'working.img'
        self.marker = self.path / 'ready'
        self.mount_point = self.path / 'ntfs'
        self.tx = Transaction(self.path / 'writeback.sqlite', fd, exchange, identity)

    def verify_dirty_image(self, image):
        if not self.ntfs_probe:
            raise FormatError('NTFS 有待检查标志，需要安装 NTFS-3G 的 ntfs-3g.probe 后才能继续')
        # A native read-write probe can make filesystem changes during open. Use a disposable clone.
        with TemporaryDirectory(dir=self.path) as scratch:
            copy = os.path.join(scratch, 'probe.img')
            subprocess.run(['/bin/cp', '-c', '-p', str(image), copy], check=True)
            result = subprocess.run([self.ntfs_probe, '--readwrite', copy], capture_output=True, text=True)
            if result.returncode:
                diagnostic = result.stderr.strip().replace(copy, '本机检查副本')
                raise FormatError(
                    f'NTFS 原生检查拒绝写入（状态 {result.returncode}）。'
                    '请在 Windows 解锁交换区，完成文件系统检查后安全弹出。'
                    + (f'\n{diagnostic}' if diagnostic else '')
                )

    def discard(self):
        if self.tx.path.exists():
            raise OSError('存在待恢复的写回日志，请先恢复 U 盘')
        if os.path.ismount(self.mount_point):
            raise OSError('本机 NTFS 镜像仍在挂载中')
        self.marker.unlink(missing_ok=True)
        self.base.unlink(missing_ok=True)
        self.work.unlink(missing_ok=True)

    def prepare(self, *, resume_only=False):
        if self.tx.recover():
            self.marker.unlink(missing_ok=True)
            sync_directory(self.path)
            self.tx.remove()
            self.discard()
        if self.marker.exists():
            if not self.base.is_file() or not self.work.is_file():
                raise FormatError('保存中的本机工作区不完整')
            with self.base.open('rb') as base:
                layout = ntfs_layout(base, self.exchange.size)
            if layout.dirty:
                self.verify_dirty_image(self.base)
            print('继续使用上次保留的本机工作区。', flush=True)
            return
        if resume_only:
            raise OSError('该 U 盘没有待保存的本机工作区')
        self.discard()
        self.mount_point.mkdir(mode=0o700, exist_ok=True)
        try:
            print('正在复制 NTFS 已分配扇区到本机稀疏镜像。', flush=True)
            with ExchangeStream(self.fd, self.exchange.lba * SECTOR + self.exchange.size, self.exchange, self.key) as reader:
                read_ntfs_boot(reader)
                layout = ntfs_layout(reader, self.exchange.size)
                if layout.dirty:
                    print(f'NTFS 卷有待检查标志（0x{layout.flags:04x}），将对本机副本做原生检查。', flush=True)
                    if not self.ntfs_probe:
                        raise FormatError('需要安装 NTFS-3G 的 ntfs-3g.probe 后才能检查此卷')
                allocated = sum(right - left for left, right in layout.ranges)
                if shutil.disk_usage(self.path).free < allocated:
                    raise OSError(f'本机空间不足，基线镜像约需 {allocated:,} 字节')
                with self.base.open('xb') as image:
                    image.truncate(self.exchange.size)
                    for offset, length in chunks(layout.ranges):
                        reader.seek(offset)
                        write_at(image.fileno(), reader.read(length), offset)
                    os.fsync(image.fileno())
            if layout.dirty:
                self.verify_dirty_image(self.base)
            subprocess.run(['/bin/cp', '-c', '-p', str(self.base), str(self.work)], check=True)
            os.chmod(self.base, 0o600)
            os.chmod(self.work, 0o600)
            # The directory is private and the marker is published only after both files exist.
            with self.marker.open('xb') as marker:
                marker.write(b'1\n')
                marker.flush()
                os.fsync(marker.fileno())
            sync_directory(self.path)
        except BaseException:
            self.discard()
            raise

    def plan(self):
        device_offset = self.exchange.lba * SECTOR
        with self.base.open('rb') as base, self.work.open('rb') as work:
            if any(os.fstat(f.fileno()).st_size != self.exchange.size for f in (base, work)):
                raise FormatError('工作镜像大小与交换区不符')
            before = ntfs_layout(base, self.exchange.size)
            after = ntfs_layout(work, self.exchange.size)
            if before.geometry != after.geometry:
                raise FormatError('NTFS 几何或卷标识发生变化，停止写回')
            if before.dirty:
                if before.flags != after.flags:
                    raise FormatError('带待检查标志的 NTFS 卷标志发生变化，停止写回')
                self.verify_dirty_image(self.base)
                self.verify_dirty_image(self.work)
            elif after.dirty:
                raise FormatError('本机 NTFS 工作镜像未干净关闭，停止写回')
            for offset, size in chunks(before.ranges):
                original = read_at(self.fd, size, device_offset + offset)
                old_data = read_at(base.fileno(), size, offset)
                if crypt(self.cipher, original, encrypt=False) != old_data:
                    raise OSError(f'原盘已改变，保留工作区并停止写回（偏移 {offset}）')
                updated = read_at(work.fileno(), size, offset)
                if updated == old_data:
                    continue
                changed = ((i, i + SECTOR) for i in range(0, size, SECTOR)
                           if old_data[i:i + SECTOR] != updated[i:i + SECTOR])
                for left, right in merge_ranges(changed):
                    yield (device_offset + offset + left, original[left:right],
                           crypt(self.cipher, updated[left:right], encrypt=True))
            for offset, size in chunks(subtract_ranges(after.ranges, before.ranges)):
                # Previously free sectors can contain stale encrypted data, even for new zero-filled files.
                original = read_at(self.fd, size, device_offset + offset)
                updated = read_at(work.fileno(), size, offset)
                encrypted = crypt(self.cipher, updated, encrypt=True)
                if original != encrypted:
                    yield device_offset + offset, original, encrypted

    def commit(self):
        if os.path.ismount(self.mount_point):
            raise OSError('必须先正常卸载本机 NTFS 镜像')
        count = self.tx.save(self.plan())
        # Keep the committed journal until the matching baseline/workspace has been retired.
        self.marker.unlink(missing_ok=True)
        sync_directory(self.path)
        if count:
            self.tx.remove()
        self.discard()
        return count

    def put_file(self, tool, source, target):
        if os.path.ismount(self.mount_point):
            raise OSError('请先卸载本机 NTFS 镜像')
        with self.work.open('rb') as image:
            fs = NTFS(image)
            if volume_flags(fs) & NTFS_DIRTY:
                raise FormatError('ntfscp 拒绝操作带待检查标志的卷。请使用 --write 挂载已通过检查的副本')
            record = fs.mft.root
            *parents, filename = target[1:].split('/')
            for part in parents:
                record = record.get(part)
                if not record.is_dir() or record.is_reparse_point():
                    raise OSError('NTFS 目标的父路径必须是普通目录')
            try:
                entry = record.get(filename)
            except NTFSNotFound:
                pass
            else:
                if not entry.is_file() or entry.is_reparse_point() or entry.segment < 24:
                    raise OSError('NTFS 目标必须是普通文件路径')
        draft = self.path / 'put.img'
        draft.unlink(missing_ok=True)
        try:
            subprocess.run(['/bin/cp', '-c', '-p', str(self.work), str(draft)], check=True)
            subprocess.run([tool, str(draft), source, target], check=True)
            with draft.open('rb') as file:
                os.fsync(file.fileno())
            draft.replace(self.work)
            sync_directory(self.path)
        finally:
            draft.unlink(missing_ok=True)


@contextmanager
def mount_work_image(workspace, driver, *, backend='fskit', env=None):
    point = workspace.mount_point
    if os.path.ismount(point):
        raise OSError('上次的本机 NTFS 镜像还在挂载中，请先卸载')
    # FSKit is supported by macFUSE 5 on recent macOS. The driver is invoked as the logged-in user.
    options = 'no_detach,norecover,windows_names,nobrowse,noatime'
    if backend == 'fskit':
        options = 'backend=fskit,' + options
    process = subprocess.Popen([driver, '-o', options, str(workspace.work), str(point)],
                               stdin=subprocess.DEVNULL, start_new_session=True, env=env)
    try:
        for _ in range(150):
            if os.path.ismount(point):
                break
            if process.poll() is not None:
                if process.returncode in (14, 15):
                    reason = ('NTFS-3G 报告 Windows 缓存或休眠状态' if process.returncode == 14
                              else 'NTFS 日志未正常关闭')
                    raise FormatError(f'{reason}，暂时只能只读访问。请在 Windows 解锁交换区，'
                                      '检查该卷并安全弹出后，再使用 --write。')
                if process.returncode == 0:
                    raise OSError('NTFS-3G 已退出，但 macOS 未建立挂载，请查看上方驱动输出')
                raise OSError(f'NTFS-3G 未能建立挂载（退出码 {process.returncode}），请查看上方驱动输出')
            time.sleep(0.2)
        else:
            raise OSError('等待 NTFS-3G 挂载本机镜像超时')
        if os.statvfs(point).f_flag & os.ST_RDONLY:
            raise FormatError('NTFS-3G 仅以只读方式打开了本机镜像，停止写回')
        yield point
        subprocess.run(['/sbin/umount', str(point)], check=True)
        if process.wait(timeout=15):
            raise OSError('NTFS-3G 退出失败，保留本机工作区')
    finally:
        # Do not force a dirty local unmount or write back a partially closed NTFS image.
        if os.path.ismount(point):
            subprocess.run(['/sbin/umount', str(point)], check=False)
        if process.poll() is None and not os.path.ismount(point):
            process.terminate()
            process.wait(timeout=5)
