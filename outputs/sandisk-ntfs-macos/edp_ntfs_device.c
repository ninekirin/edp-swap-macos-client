/* Transport adapter for libntfs-3g's documented ntfs_device_operations API. */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/disk.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include "types.h"
#include "volume.h"
#include "device.h"
#include "cache.h"

#define MAX_TRANSFER (1024 * 1024)

struct channel {
    int fd;
    s64 position;
    s64 size;
};

static int transfer(int fd, void *area, size_t size, int sending)
{
    unsigned char *data = area;
    while (size) {
        ssize_t count = sending ? send(fd, data, size, 0) : recv(fd, data, size, 0);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0) {
            if (count == 0)
                errno = EIO;
            return -1;
        }
        data += count;
        size -= (size_t)count;
    }
    return 0;
}

static int request(struct channel *ch, int op, s64 offset, uint32_t size, void *data)
{
    unsigned char frame[16] = {(unsigned char)op};
    for (int i = 0; i < 4; i++)
        frame[7 - i] = (unsigned char)(size >> (8 * i));
    for (int i = 0; i < 8; i++)
        frame[15 - i] = (unsigned char)((uint64_t)offset >> (8 * i));
    if (transfer(ch->fd, frame, sizeof frame, 1) < 0 ||
        (op == 'W' && transfer(ch->fd, data, size, 1) < 0))
        return -1;
    unsigned char status[4];
    if (transfer(ch->fd, status, sizeof status, 0) < 0)
        return -1;
    uint32_t response = 0;
    for (int i = 0; i < 4; i++)
        response = (response << 8) | status[i];
    if (response) {
        errno = response > INT_MAX ? EIO : (int)response;
        return -1;
    }
    if (op == 'R' && transfer(ch->fd, data, size, 0) < 0)
        return -1;
    return 0;
}

static int bridge_open(struct ntfs_device *dev, int flags)
{
    if (NDevOpen(dev)) {
        errno = EBUSY;
        return -1;
    }
    const char *path = getenv("EDP_BLOCK_SOCKET");
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    if (!path || strlen(path) >= sizeof address.sun_path) {
        errno = EINVAL;
        return -1;
    }
    struct stat info;
    if (stat(dev->d_name, &info) < 0)
        return -1;
    if (!S_ISREG(info.st_mode) || info.st_size <= 0) {
        errno = EINVAL;
        return -1;
    }
    struct channel *ch = calloc(1, sizeof *ch);
    if (!ch)
        return -1;
    ch->size = info.st_size;
    ch->fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (ch->fd < 0) {
        free(ch);
        return -1;
    }
    int yes = 1;
    memcpy(address.sun_path, path, strlen(path) + 1);
    if (setsockopt(ch->fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof yes) < 0 ||
        connect(ch->fd, (struct sockaddr *)&address, sizeof address) < 0) {
        int error = errno;
        close(ch->fd);
        free(ch);
        errno = error;
        return -1;
    }
    dev->d_private = ch;
    if ((flags & O_ACCMODE) == O_RDONLY)
        NDevSetReadOnly(dev);
    else
        NDevClearReadOnly(dev);
    NDevSetOpen(dev);
    return 0;
}

static int bridge_sync(struct ntfs_device *dev)
{
    if (request(dev->d_private, 'S', 0, 0, NULL) < 0)
        return -1;
    NDevClearDirty(dev);
    return 0;
}

static int bridge_close(struct ntfs_device *dev)
{
    struct channel *ch = dev->d_private;
    int status = request(ch, 'C', 0, 0, NULL);
    int error = errno;
    close(ch->fd);
    free(ch);
    dev->d_private = NULL;
    NDevClearOpen(dev);
    errno = error;
    return status;
}

static s64 bridge_seek(struct ntfs_device *dev, s64 offset, int whence)
{
    struct channel *ch = dev->d_private;
    s64 base = 0;
    if (whence == SEEK_CUR)
        base = ch->position;
    else if (whence == SEEK_END)
        base = ch->size;
    else if (whence != SEEK_SET) {
        errno = EINVAL;
        return -1;
    }
    s64 result;
    if (__builtin_add_overflow(base, offset, &result) || result < 0) {
        errno = EINVAL;
        return -1;
    }
    ch->position = result;
    return result;
}

static s64 bridge_io(struct ntfs_device *dev, void *area, s64 count, s64 offset, int writing)
{
    struct channel *ch = dev->d_private;
    if (offset < 0 || count < 0) {
        errno = EINVAL;
        return -1;
    }
    if (writing && NDevReadOnly(dev)) {
        errno = EROFS;
        return -1;
    }
    if (offset >= ch->size || count > ch->size - offset) {
        if (writing) {
            errno = ENOSPC;
            return -1;
        }
        count = offset >= ch->size ? 0 : ch->size - offset;
    }
    unsigned char *buf = area;
    for (s64 done = 0; done < count;) {
        uint32_t size = count - done > MAX_TRANSFER ? MAX_TRANSFER : (uint32_t)(count - done);
        if (request(ch, writing ? 'W' : 'R', offset + done, size, buf + done) < 0)
            return -1;
        if (writing)
            NDevSetDirty(dev);
        done += size;
    }
    return count;
}

static s64 bridge_pread(struct ntfs_device *dev, void *data, s64 count, s64 offset)
{
    return bridge_io(dev, data, count, offset, 0);
}

static s64 bridge_pwrite(struct ntfs_device *dev, const void *data, s64 count, s64 offset)
{
    return bridge_io(dev, (void *)data, count, offset, 1);
}

static s64 bridge_read(struct ntfs_device *dev, void *data, s64 count)
{
    struct channel *ch = dev->d_private;
    s64 result = bridge_pread(dev, data, count, ch->position);
    if (result > 0)
        ch->position += result;
    return result;
}

static s64 bridge_write(struct ntfs_device *dev, const void *data, s64 count)
{
    struct channel *ch = dev->d_private;
    s64 result = bridge_pwrite(dev, data, count, ch->position);
    if (result > 0)
        ch->position += result;
    return result;
}

static int bridge_stat(struct ntfs_device *dev, struct stat *info)
{
    return stat(dev->d_name, info);
}

static int bridge_ioctl(struct ntfs_device *dev, unsigned long code, void *result)
{
    struct channel *ch = dev->d_private;
    if (code == DKIOCGETBLOCKSIZE) {
        *(uint32_t *)result = 512;
        return 0;
    }
    if (code == DKIOCGETBLOCKCOUNT) {
        *(uint64_t *)result = ch->size / 512;
        return 0;
    }
    errno = ENOTTY;
    return -1;
}

static struct ntfs_device_operations operations = {
    .open = bridge_open, .close = bridge_close, .seek = bridge_seek,
    .read = bridge_read, .write = bridge_write, .pread = bridge_pread,
    .pwrite = bridge_pwrite, .sync = bridge_sync, .stat = bridge_stat,
    .ioctl = bridge_ioctl,
};

ntfs_volume *edp_ntfs_mount(const char *name, ntfs_mount_flags flags)
{
    struct ntfs_device *dev = ntfs_device_alloc(name, 0, &operations, NULL);
    if (!dev)
        return NULL;
    /* The EDP writer must stop before FUSE setup if NTFS rejects writes. */
    ntfs_volume *vol = ntfs_device_mount(dev, flags & ~NTFS_MNT_MAY_RDONLY);
    if (!vol) {
        int error = errno;
        ntfs_device_free(dev);
        errno = error;
        return NULL;
    }
    ntfs_create_lru_caches(vol);
    return vol;
}
