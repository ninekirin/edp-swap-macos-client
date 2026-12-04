#!/bin/sh
set -eu
project=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
version=2026.11.30
checksum=ef7162b8a94dc1a718d6e1e035345ae5ab96e8fa662b08ffccf06dd46baded43
export PKG_CONFIG_PATH="/usr/local/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
pkg-config --exists fuse || { printf '%s\n' 'macFUSE 2.x SDK is missing (fuse.pc).' >&2; exit 1; }

scratch=$(mktemp -d /tmp/edp-ntfs-bridge.XXXXXXXX)
trap 'rm -rf "$scratch"' EXIT
trap 'exit 130' HUP INT TERM
archive="$scratch/ntfs.tar.gz"
if [ "$#" -eq 1 ]; then
    cp "$1" "$archive"
elif [ "$#" -eq 0 ]; then
    curl -fLsS --retry 2 "https://tuxera.com/opensource/ntfs-3g_ntfsprogs-$version.tgz" -o "$archive"
else
    printf '%s\n' 'Usage: build-ntfs-bridge.sh [verified source archive]' >&2
    exit 2
fi
printf '%s  %s\n' "$checksum" "$archive" | shasum -a 256 -c
(cd "$scratch" && tar -xzf "$archive")
cd "$scratch/ntfs-3g-$version"
./configure --with-fuse=external --disable-fuse3 --disable-ldconfig
make -C libntfs-3g -j "$(sysctl -n hw.ncpu)"

# Only the NTFS-3G frontend's mount entry point is redirected to EDP device I/O.
# shellcheck disable=SC2046
cc -std=gnu23 -O2 -DHAVE_CONFIG_H -D_FILE_OFFSET_BITS=64 -DFUSE_USE_VERSION=26 \
    -Dntfs_mount=edp_ntfs_mount -DPLUGIN_DIR='"/nonexistent"' -I. -Iinclude/ntfs-3g \
    $(pkg-config --cflags fuse) src/ntfs-3g.c src/ntfs-3g_common.c "$project/edp_ntfs_device.c" \
    libntfs-3g/.libs/libntfs-3g.a $(pkg-config --libs fuse) -liconv -licucore \
    -framework CoreFoundation -framework DiskArbitration -pthread -o "$scratch/ntfs-3g-edp"
codesign --force --sign - "$scratch/ntfs-3g-edp"
mkdir -p "$project/.ntfs-tools/bin"
install -m 0755 "$scratch/ntfs-3g-edp" "$project/.ntfs-tools/bin/.ntfs-3g-edp.new"
mv -f "$project/.ntfs-tools/bin/.ntfs-3g-edp.new" "$project/.ntfs-tools/bin/ntfs-3g-edp"
"$project/.ntfs-tools/bin/ntfs-3g-edp" --version
