"""An encrypted sector overlay for the on-demand NTFS-3G device."""

from collections import OrderedDict
from contextlib import closing, contextmanager
import errno
import hashlib
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import stat
import struct
from tempfile import TemporaryDirectory
import threading

from edp_read import CHUNK, FormatError, SECTOR, sm4_cipher
from edp_write import Transaction, crypt, read_at, sync_directory

BLOCK = 4096
PAGE = 64 * 1024
HEADER = struct.Struct('>B3xIQ')
STATUS = struct.Struct('>I')


def receive(sock, size):
    output = bytearray(size)
    view = memoryview(output)
    while view:
        count = sock.recv_into(view)
        if not count:
            raise EOFError('NTFS-3G 的块设备连接已结束')
        view = view[count:]
    return output


class Overlay:
    def __init__(self, fd, exchange, key, identity, storage):
        self.fd = fd
        self.start = exchange.lba * SECTOR
        self.size = exchange.size
        self.cipher = sm4_cipher(key)
        self.path = storage / identity / 'overlay-v1'
        self.db = self.path / 'changes.sqlite'
        self.work = self.path / 'volume.ref'
        self.mount_point = self.path / 'ntfs'
        self.tx = Transaction(self.path / 'writeback.sqlite', fd, exchange, identity)

    def connect(self):
        conn = sqlite3.connect(self.db)
        conn.execute('PRAGMA synchronous=FULL')
        conn.execute('PRAGMA fullfsync=ON')
        return conn

    def initialize(self):
        self.path.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.mount_point.mkdir(mode=0o700, exist_ok=True)
        if os.path.ismount(self.mount_point):
            raise OSError('上次的本机 NTFS 卷仍在挂载中，请先卸载')
        if not self.db.exists():
            fd = os.open(self.db, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
        with closing(self.connect()) as conn, conn:
            conn.executescript('''
                CREATE TABLE IF NOT EXISTS sessions (id INTEGER PRIMARY KEY, state TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS blocks (
                    session INTEGER, address INTEGER, data BLOB NOT NULL,
                    PRIMARY KEY(session, address)
                ) WITHOUT ROWID;
                CREATE TABLE IF NOT EXISTS reads (
                    session INTEGER, address INTEGER, digest BLOB NOT NULL,
                    PRIMARY KEY(session, address)
                ) WITHOUT ROWID;
            ''')
        # Publish the database and its directory entries before accepting edits.
        sync_directory(self.path)
        recovered_commit = self.tx.recover()
        if recovered_commit:
            self.clear()
            self.tx.remove()
        with closing(self.connect()) as conn, conn:
            interrupted = conn.execute("UPDATE sessions SET state='interrupted' WHERE state='active'").rowcount
        if interrupted:
            print('上次挂载未正常结束，已隔离该次暂存数据。之前正常卸载的修改仍可使用。', flush=True)
        # This placeholder gives the macFUSE frontend a path and virtual size. It is never populated.
        fd = os.open(self.work, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.ftruncate(fd, self.size)
        finally:
            os.close(fd)
        return recovered_commit

    def has_changes(self):
        if not self.db.exists():
            return False
        with closing(self.connect()) as conn:
            return conn.execute('SELECT 1 FROM blocks WHERE session=0 LIMIT 1').fetchone() is not None

    def validate_reads(self, conn):
        for offset, digest in conn.execute('SELECT address, digest FROM reads WHERE session=0 ORDER BY address'):
            if offset < 0 or offset >= self.size or offset % PAGE:
                raise FormatError('按需工作区读取记录范围无效')
            current = read_at(self.fd, min(PAGE, self.size - offset), self.start + offset)
            if hashlib.sha256(current).digest() != digest:
                raise OSError(f'原盘在暂存后发生变化，保留暂存数据并停止写回（交换区偏移 {offset}）')

    def begin(self):
        with closing(self.connect()) as conn, conn:
            self.validate_reads(conn)
            cursor = conn.execute("INSERT INTO sessions(state) VALUES ('active')")
            return cursor.lastrowid

    def finish(self, session):
        with closing(self.connect()) as conn, conn:
            conn.execute('''INSERT INTO blocks SELECT 0,address,data FROM blocks WHERE session=?
                            ON CONFLICT(session,address) DO UPDATE SET data=excluded.data''', (session,))
            conn.execute('''INSERT OR IGNORE INTO reads SELECT 0,address,digest FROM reads WHERE session=?''', (session,))
            conn.execute('DELETE FROM blocks WHERE session=?', (session,))
            conn.execute('DELETE FROM reads WHERE session=?', (session,))
            conn.execute('DELETE FROM sessions WHERE id=?', (session,))
            if not conn.execute('SELECT 1 FROM blocks WHERE session=0 LIMIT 1').fetchone():
                conn.execute('DELETE FROM reads WHERE session=0')

    def clear(self):
        with closing(self.connect()) as conn, conn:
            conn.execute('DELETE FROM blocks WHERE session=0')
            conn.execute('DELETE FROM reads WHERE session=0')
        # Deleted encrypted blocks are reusable by SQLite, while interrupted sessions are retained.

    def remove_empty_database(self):
        with closing(self.connect()) as conn:
            occupied = any(conn.execute(f'SELECT 1 FROM {table} LIMIT 1').fetchone()
                           for table in ('sessions', 'blocks', 'reads'))
        if not occupied:
            self.db.unlink()
            sync_directory(self.path)

    def discard(self):
        if self.tx.path.exists():
            raise OSError('存在待恢复的写回日志，请先恢复 U 盘')
        self.clear()
        self.remove_empty_database()

    def plan(self, conn):
        self.validate_reads(conn)
        loaded_page = None
        raw_page = b''
        for offset, updated in conn.execute('SELECT address,data FROM blocks WHERE session=0 ORDER BY address'):
            size = min(BLOCK, self.size - offset)
            if not 0 <= offset < self.size or offset % BLOCK or len(updated) != size:
                raise FormatError('按需工作区写入记录范围无效')
            page = offset // PAGE * PAGE
            if loaded_page != page:
                digest = conn.execute('SELECT digest FROM reads WHERE session=0 AND address=?', (page,)).fetchone()
                raw_page = read_at(self.fd, min(PAGE, self.size - page), self.start + page)
                if digest is None or hashlib.sha256(raw_page).digest() != digest[0]:
                    raise OSError(f'原盘在暂存后发生变化，停止准备写回（交换区偏移 {page}）')
                loaded_page = page
            inside = offset - page
            original = raw_page[inside:inside + size]
            if original != updated:
                yield self.start + offset, original, updated

    def commit(self):
        if os.path.ismount(self.mount_point):
            raise OSError('必须先正常卸载本机 NTFS 卷')
        with closing(self.connect()) as conn:
            count = self.tx.save(self.plan(conn))
        self.clear()
        if count:
            self.tx.remove()
        self.remove_empty_database()
        return count

    @contextmanager
    def mount_session(self):
        session = self.begin()
        with TemporaryDirectory(prefix='edpblk-', dir='/tmp') as scratch:
            with BlockServer(self, session, Path(scratch) / 'io.sock') as service:
                yield service.path
            if service.error is not None:
                raise OSError(f'按需块设备失败，已隔离本次暂存数据：{service.error}')
            if not service.closed:
                raise OSError('NTFS-3G 未确认干净关闭，已隔离本次暂存数据')
        self.finish(session)


def put_mounted_file(point, source, target):
    dest = point
    *parents, filename = target[1:].split('/')
    for name in parents:
        dest /= name
        if dest.is_symlink() or not dest.is_dir():
            raise OSError('NTFS 目标的父路径必须是普通目录')
    dest /= filename
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, 'wb') as output, open(source, 'rb') as local:
        if not stat.S_ISREG(os.fstat(output.fileno()).st_mode):
            raise OSError('NTFS 目标必须是普通文件')
        output.truncate(0)
        shutil.copyfileobj(local, output, CHUNK)


class SessionIO:
    def __init__(self, overlay, session, conn):
        self.overlay = overlay
        self.session = session
        self.conn = conn
        self.cache = OrderedDict()

    def source_page(self, address):
        if address not in self.cache:
            volume = self.overlay
            raw = read_at(volume.fd, min(PAGE, volume.size - address), volume.start + address)
            digest = hashlib.sha256(raw).digest()
            previous = self.conn.execute('SELECT digest FROM reads WHERE session IN (0,?) AND address=?',
                                         (self.session, address))
            if any(row[0] != digest for row in previous):
                raise OSError(f'原盘在暂存后发生变化（交换区偏移 {address}）')
            self.conn.execute('INSERT OR IGNORE INTO reads VALUES (?,?,?)', (self.session, address, digest))
            self.cache[address] = crypt(volume.cipher, raw, encrypt=False)
            if len(self.cache) > 64:
                self.cache.popitem(last=False)
        self.cache.move_to_end(address)
        return self.cache[address]

    def read(self, offset, size):
        end = offset + size
        start = offset // BLOCK * BLOCK
        records = self.conn.execute('''SELECT address,data FROM blocks WHERE session IN (0,?)
                                       AND address>=? AND address<? ORDER BY session''', (self.session, start, end))
        patches = dict(records)
        data = bytearray()
        for address in range(start, end, BLOCK):
            if address in patches:
                data.extend(crypt(self.overlay.cipher, patches[address], encrypt=False))
            else:
                page = address // PAGE * PAGE
                pos = address - page
                data.extend(self.source_page(page)[pos:pos + BLOCK])
        skip = offset - start
        return data[skip:skip + size]

    def write(self, offset, data):
        start = offset // BLOCK * BLOCK
        end = min(self.overlay.size, (offset + len(data) + BLOCK - 1) // BLOCK * BLOCK)
        whole = self.read(start, end - start)
        inside = offset - start
        whole[inside:inside + len(data)] = data
        encrypted = crypt(self.overlay.cipher, whole, encrypt=True)
        self.conn.executemany('''INSERT INTO blocks VALUES (?,?,?)
                                ON CONFLICT(session,address) DO UPDATE SET data=excluded.data''',
                              ((self.session, start + index, encrypted[index:index + BLOCK])
                               for index in range(0, len(encrypted), BLOCK)))


class BlockServer:
    def __init__(self, overlay, session, path):
        self.overlay = overlay
        self.session = session
        self.path = path
        self.closed = False
        self.error = None
        self.stop = threading.Event()
        self.client = None

    def __enter__(self):
        self.listener = socket.socket(socket.AF_UNIX)
        try:
            self.listener.bind(str(self.path))
            self.listener.listen(1)
            self.listener.settimeout(0.25)
            self.thread = threading.Thread(target=self.serve, daemon=True)
            self.thread.start()
            return self
        except BaseException:
            self.listener.close()
            raise

    def __exit__(self, *_):
        self.stop.set()
        if self.client is not None and not self.closed:
            try:
                self.client.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.thread.join(timeout=10)
        self.listener.close()
        if self.thread.is_alive():
            raise OSError('按需块设备未能正常停止')

    def serve(self):
        try:
            while not self.stop.is_set():
                try:
                    self.client, _ = self.listener.accept()
                except TimeoutError:
                    continue
                with self.client, closing(self.overlay.connect()) as conn:
                    io = SessionIO(self.overlay, self.session, conn)
                    while not self.stop.is_set():
                        if self.handle(io):
                            return
        except (EOFError, OSError, ValueError, sqlite3.Error) as error:
            if not self.stop.is_set():
                self.error = error

    def handle(self, io):
        op, size, offset = HEADER.unpack(receive(self.client, HEADER.size))
        try:
            if op in (ord('R'), ord('W')):
                if not 0 < size <= CHUNK or offset + size > self.overlay.size:
                    raise OSError(errno.EINVAL, '块设备请求超出交换区')
                with io.conn:
                    if op == ord('R'):
                        result = io.read(offset, size)
                    else:
                        io.write(offset, receive(self.client, size))
                        result = b''
            elif op in (ord('C'), ord('S')) and (size, offset) == (0, 0):
                io.conn.commit()
                result = b''
            else:
                raise OSError(errno.EINVAL, '未知块设备请求')
        except (EOFError, OSError, ValueError, sqlite3.Error) as error:
            self.error = error
            self.client.sendall(STATUS.pack(getattr(error, 'errno', None) or errno.EIO))
            # End the session after an I/O failure so an inconsistent draft cannot be promoted.
            return True
        self.client.sendall(STATUS.pack(0))
        if result:
            self.client.sendall(result)
        if op == ord('C'):
            self.closed = True
        return self.closed
