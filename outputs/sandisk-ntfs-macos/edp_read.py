#!/usr/bin/env python3
"""Read the password-protected NTFS exchange volume of this EDP USB device."""

import argparse
from collections import OrderedDict
from dataclasses import dataclass
import getpass
import hashlib
import io
import json
import os
import plistlib
import re
import shutil
import stat
import struct
import subprocess
import sys
import warnings
import zlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from dissect.ntfs import NTFS
from dissect.ntfs.exceptions import Error as NTFSError
from dissect.ntfs.util import apply_fixup

SECTOR = 512
DISK_BYTES = 61_505_273_856
USB_ID = b"078155a3"
DEVICE_NAME = "SanDisk 3.2Gen1"
METADATA_SALT = b"EDPSECDISK200709"
CHUNK = 1024 * 1024


class FormatError(ValueError):
    pass


def u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def u64(data, offset):
    return struct.unpack_from("<Q", data, offset)[0]


def edp_crc(data):
    return zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF


def gf_product(a, b):
    value = 0
    while b:
        if b & 1:
            value ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return value


def aes_substitution(byte):
    # Multiplicative inverse in GF(2^8), followed by the AES affine transform.
    inverse = 0 if byte == 0 else 1
    power = byte
    for bit in range(8):
        if (254 >> bit) & 1:
            inverse = gf_product(inverse, power)
        power = gf_product(power, power)
    affine = inverse
    for shift in range(1, 5):
        affine ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xFF
    return affine ^ 0x63


AES_SBOX = tuple(aes_substitution(i) for i in range(256))
AES_INV_SBOX = tuple(AES_SBOX.index(i) for i in range(256))
INV_MIX = tuple(tuple(gf_product(factor, i) for i in range(256)) for factor in (9, 11, 13, 14))


def aes128_round_keys(key):
    schedule = bytearray(key)
    round_constant = 1
    for word in range(4, 44):
        tail = schedule[-4:]
        if word % 4 == 0:
            tail = bytearray(AES_SBOX[i] for i in tail[1:] + tail[:1])
            tail[0] ^= round_constant
            round_constant = gf_product(round_constant, 2)
        previous = (word - 4) * 4
        schedule.extend(schedule[previous + i] ^ tail[i] for i in range(4))
    return bytes(schedule)


def aes_decrypt_block(block, schedule):
    state = [byte ^ key for byte, key in zip(block, schedule[160:])]
    m9, m11, m13, m14 = INV_MIX
    for round_index in range(9, -1, -1):
        state = [
            AES_INV_SBOX[state[((column - row) % 4) * 4 + row]]
            ^ schedule[round_index * 16 + column * 4 + row]
            for column in range(4)
            for row in range(4)
        ]
        if round_index:
            mixed = []
            for start in range(0, 16, 4):
                a, b, c, d = state[start:start + 4]
                mixed.extend((
                    m14[a] ^ m11[b] ^ m13[c] ^ m9[d],
                    m9[a] ^ m14[b] ^ m11[c] ^ m13[d],
                    m13[a] ^ m9[b] ^ m14[c] ^ m11[d],
                    m11[a] ^ m13[b] ^ m9[c] ^ m14[d],
                ))
            state = mixed
    return bytes(state)


def decode_metadata(ciphertext, crc):
    mask = struct.pack("<I", crc) * 4
    base_key = bytes(a ^ b for a, b in zip(METADATA_SALT, mask))
    schedule = aes128_round_keys(base_key)
    plaintext = bytearray()
    for offset in range(0, len(ciphertext), 16):
        tweak = struct.pack("<Q", offset) * 22
        round_keys = bytes(a ^ b for a, b in zip(schedule, tweak))
        plaintext.extend(aes_decrypt_block(ciphertext[offset:offset + 16], round_keys))
    return bytes(plaintext)


@dataclass(frozen=True)
class Exchange:
    lba: int
    size: int
    password_crc: int
    key_crc: int
    encrypted_key: bytes


def parse_header(head):
    if len(head) != 64 * SECTOR or head[510:512] != b"\x55\xaa":
        raise FormatError("缺少完整的 EDP 磁盘头或 MBR 签名")

    tag = bytearray(head[4 * SECTOR:5 * SECTOR])
    marker = re.match(rb"\$\$\$(\d{1,10})\$\$\$", tag)
    if not marker:
        raise FormatError("LBA 4 缺少 EDP 标记")
    number = int(marker[1])
    rolling = (number ^ (number >> 16)) & 0xFFFF
    for index in range(244):
        offset = 24 + 2 * index
        struct.pack_into("<H", tag, offset, u16(tag, offset) ^ rolling)
        rolling = (rolling + 255 - index) & 0xFFFF
    header = tag[24:71]
    if u32(header, 0) != number ^ 0x88888888 or header[33:37] != b"LLGB":
        raise FormatError("EDP 布局头校验失败")
    table_lba, table_count = header[43:45]
    if table_count != 1 or not 1 <= table_lba < 63:
        raise FormatError("EDP 分区表位置不受支持")

    device = head[11 * SECTOR:12 * SECTOR]
    if device[:4] != b"DRKB":
        raise FormatError("LBA 11 缺少 DRKB 标记")
    binding_crc = edp_crc(device[:256] + USB_ID + struct.pack("<Q", DISK_BYTES))
    identity = decode_metadata(device[256:], binding_crc)
    if identity[:4] != b"PDKB" or b"\0" not in identity[4:]:
        raise FormatError("设备标识校验失败，请核对 U 盘型号和原始容量")
    identity_name = identity[4:].split(b"\0", 1)[0].lower()
    if not identity_name:
        raise FormatError("EDP 设备标识为空")
    table = decode_metadata(head[table_lba * SECTOR:(table_lba + 1) * SECTOR], edp_crc(identity_name))
    if u16(table, 288) ^ 0x88 != 0x206:
        raise FormatError("EDP 分区表版本不受支持")

    exchanges = []
    for start in range(0, 288, 96):
        record = table[start:start + 96]
        if record[:4] != b"EDPF":
            raise FormatError("EDP 分区记录校验失败")
        if u32(record, 12) == 2:
            if record[88] != 2:
                raise FormatError("交换区加密算法不受支持")
            exchanges.append(Exchange(u64(record, 24), u64(record, 40), u32(record, 48),
                                      u32(record, 52), record[56:72]))
    if len(exchanges) != 1:
        raise FormatError("应当有且只有一个 EDP 交换区")
    exchange = exchanges[0]
    boot_start, boot_count = struct.unpack_from("<II", head, 454)
    if (boot_start, boot_count, exchange.lba) != (63, 20417, 20480):
        raise FormatError("启动区或交换区的起始扇区与设备布局不符")
    if exchange.size == 0 or exchange.size % SECTOR or exchange.lba * SECTOR + exchange.size > DISK_BYTES:
        raise FormatError("EDP 交换区范围无效")
    return exchange


def sm4_cipher(key):
    return Cipher(algorithms.SM4(key), modes.ECB())


def unlock(exchange, password):
    try:
        encoded = password.encode("gbk")
    except UnicodeEncodeError as error:
        raise FormatError("交换区口令包含无法用 GBK 编码的字符") from error
    if not 1 <= len(encoded) <= 20 or edp_crc(encoded) != exchange.password_crc:
        raise FormatError("交换区口令校验失败")
    password_key = hashlib.md5(encoded).digest()
    decryptor = sm4_cipher(password_key).decryptor()
    volume_key = decryptor.update(exchange.encrypted_key) + decryptor.finalize()
    if edp_crc(volume_key) != exchange.key_crc:
        raise FormatError("交换区数据密钥校验失败")
    return volume_key


def open_source(source, *, writable=False):
    device_path = re.fullmatch(r"/dev/r(disk\d+)", source)
    if device_path:
        info = plistlib.loads(subprocess.check_output([
            "/usr/sbin/diskutil", "info", "-plist", device_path[1],
        ]))
        expected = {
            "DeviceIdentifier": device_path[1], "WholeDisk": True, "Internal": False,
            "BusProtocol": "USB", "VirtualOrPhysical": "Physical", "TotalSize": DISK_BYTES,
            "DeviceBlockSize": SECTOR, "MediaName": DEVICE_NAME,
        }
        if any(info.get(name) != value for name, value in expected.items()):
            raise FormatError("该设备的型号、容量或接口与此 U 盘不符")
    elif writable or not stat.S_ISREG(os.stat(source).st_mode):
        raise FormatError("输入必须是普通镜像文件或完整的 /dev/rdiskN USB 设备")

    mode = os.O_RDWR if writable else os.O_RDONLY
    fd = os.open(source, mode | os.O_NONBLOCK)
    try:
        attributes = os.fstat(fd)
        if device_path and stat.S_ISCHR(attributes.st_mode):
            return fd, DISK_BYTES
        if not device_path and stat.S_ISREG(attributes.st_mode):
            return fd, attributes.st_size
        raise FormatError("打开后的数据源类型与预期不符")
    except BaseException:
        os.close(fd)
        raise


class ExchangeStream(io.RawIOBase):
    def __init__(self, fd, source_size, exchange, key):
        super().__init__()
        self.fd = fd
        self.disk_offset = exchange.lba * SECTOR
        self.length = exchange.size
        self.available = min(self.length, max(0, source_size - self.disk_offset))
        self.position = 0
        self.cipher = sm4_cipher(key)
        self.cache = OrderedDict()

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_CUR:
            offset += self.position
        elif whence == os.SEEK_END:
            offset += self.length
        elif whence != os.SEEK_SET:
            raise ValueError("无效定位方式")
        if offset < 0:
            raise ValueError("无效的负数偏移")
        self.position = offset
        return offset

    def readinto(self, output):
        count = min(len(output), max(0, self.length - self.position))
        if count and self.position + count > self.available:
            lba = (self.disk_offset + max(self.position, self.available)) // SECTOR
            raise OSError(f"输入镜像缺少 LBA {lba}，请使用完整镜像或原始 U 盘")
        done = 0
        while done < count:
            start = self.position // CHUNK * CHUNK
            if start not in self.cache:
                # Use sector-aligned reads even when the NTFS parser requests individual bytes.
                n = min(CHUNK, self.available - start)
                enc = os.pread(self.fd, n, self.disk_offset + start)
                if len(enc) != n or n % 16:
                    raise OSError(f"无法完整读取磁盘偏移 {self.disk_offset + start}")
                decryptor = self.cipher.decryptor()
                self.cache[start] = decryptor.update(enc) + decryptor.finalize()
                if len(self.cache) > 16:
                    self.cache.popitem(last=False)
            self.cache.move_to_end(start)
            plaintext = self.cache[start]
            index = self.position - start
            take = min(len(plaintext) - index, count - done)
            output[done:done + take] = plaintext[index:index + take]
            done += take
            self.position += take
        return done


@dataclass(frozen=True)
class NTFSGeometry:
    sectors_per_cluster: int
    mft_offset: int
    mirror_offset: int
    record_size: int


def read_ntfs_boot(stream):
    boot = stream.read(SECTOR)
    if boot[3:11] != b"NTFS    " or boot[510:512] != b"\x55\xaa":
        raise FormatError("解密后的交换区缺少 NTFS 引导签名")
    sectors_per_cluster = boot[13]
    if u16(boot, 11) != SECTOR or sectors_per_cluster not in (1, 2, 4, 8, 16, 32, 64, 128):
        raise FormatError("NTFS 扇区或簇尺寸不受支持")
    cluster_size = sectors_per_cluster * SECTOR
    sector_count = u64(boot, 40)
    if not 0 < sector_count < stream.length // SECTOR:
        raise FormatError("NTFS 卷大小超出交换区")
    mft_offset = u64(boot, 48) * cluster_size
    mirror_offset = u64(boot, 56) * cluster_size
    record_code = struct.unpack_from("<b", boot, 64)[0]
    if not -20 <= record_code <= 127 or record_code == 0:
        raise FormatError("NTFS 文件记录尺寸无效")
    record_size = (1 << -record_code) if record_code < 0 else record_code * cluster_size
    if not SECTOR <= record_size <= CHUNK or record_size % SECTOR:
        raise FormatError("NTFS 文件记录尺寸不受支持")
    if any(not 0 < offset <= sector_count * SECTOR - record_size for offset in (mft_offset, mirror_offset)):
        raise FormatError("NTFS 文件表位置超出交换区")
    return NTFSGeometry(sectors_per_cluster, mft_offset, mirror_offset, record_size)


def probe(stream, geometry, exchange):
    print(f"EDP 0x206 | 交换区 LBA {exchange.lba} | {exchange.size:,} 字节 | SM4-ECB")
    print(f"NTFS 引导扇区已验证 | 簇 {geometry.sectors_per_cluster * SECTOR:,} 字节")
    for name, offset in (("$MFTMirr", geometry.mirror_offset), ("$MFT", geometry.mft_offset)):
        lba = exchange.lba + offset // SECTOR
        if offset + geometry.record_size > stream.available:
            print(f"{name} 在 LBA {lba}，超出已捕获的镜像范围")
            continue
        stream.seek(offset)
        record = stream.read(geometry.record_size)
        if record[:4] != b"FILE":
            raise FormatError(f"{name} 记录签名无效（LBA {lba}）")
        apply_fixup(record)
        print(f"{name} 的首记录签名和 NTFS 扇区校验已验证（LBA {lba}）")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", help="整盘镜像或 /dev/rdiskN")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("probe", help="验证口令、交换区和 NTFS 头")
    ls = commands.add_parser("list", help="列出 NTFS 目录")
    ls.add_argument("path", default="/", nargs="?")
    cat = commands.add_parser("cat", help="将文件导出到标准输出")
    cat.add_argument("path")
    args = parser.parse_args()

    fd, source_size = open_source(args.source)
    try:
        exchange = parse_header(os.pread(fd, 64 * SECTOR, 0))
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            key = unlock(exchange, getpass.getpass("交换区口令（区分大小写）: "))
        with ExchangeStream(fd, source_size, exchange, key) as stream:
            geometry = read_ntfs_boot(stream)
            if args.command == "probe":
                probe(stream, geometry, exchange)
                return
            fs = NTFS(stream)
            record = fs.mft.get(args.path)
            if args.command == "list":
                if not record.is_dir():
                    raise FormatError("指定路径不是目录")
                for name in sorted(record.listdir(ignore_dos=True), key=str.casefold):
                    print(json.dumps(name, ensure_ascii=False))
            else:
                if not record.is_file() or record.is_reparse_point():
                    raise FormatError("指定路径必须是普通文件")
                with record.open() as content:
                    shutil.copyfileobj(content, sys.stdout.buffer, CHUNK)
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except (EOFError, getpass.GetPassWarning):
        sys.exit("需要在终端中交互输入交换区口令")
    except (OSError, ValueError, NTFSError, subprocess.CalledProcessError) as error:
        sys.exit(f"读取失败：{error}")
