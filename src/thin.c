#include "tld.h"

int archive_magic(const uint8_t *data, size_t size) {
    if (size < 8) return 0;
    return memcmp(data, "!<arch>\n", 8) == 0 || memcmp(data, "!<thin>\n", 8) == 0;
}

char *thin_member_path(const char *archive_path, const char *name) {
    if (name[0] == '/') return xstrdup(name);
    const char *slash = strrchr(archive_path, '/');
    if (!slash) return xstrdup(name);
    size_t dlen = (size_t)(slash - archive_path);
    size_t nlen = strlen(name);
    char *path = xmalloc(dlen + 1 + nlen + 1);
    memcpy(path, archive_path, dlen);
    path[dlen] = '/';
    memcpy(path + dlen + 1, name, nlen + 1);
    return path;
}

int thin_read_member(const char *archive_path, const char *name, uint8_t **data, size_t *size,
                     uint64_t *dev, uint64_t *ino, int64_t *mtime_ns) {
    char *path = thin_member_path(archive_path, name);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { free(path); return -1; }
    struct stat st;
    if (fstat(fd, &st) < 0) { close(fd); free(path); return -1; }
    if (dev) *dev = (uint64_t)st.st_dev;
    if (ino) *ino = (uint64_t)st.st_ino;
    if (mtime_ns) *mtime_ns = (int64_t)st.st_mtim.tv_sec * 1000000000 +
                              (int64_t)st.st_mtim.tv_nsec;
    size_t sz = (size_t)st.st_size;
    uint8_t *p = mmap(NULL, sz ? sz : 1, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (p == MAP_FAILED) { free(path); return -1; }
    madvise(p, sz, MADV_WILLNEED);
    free(path);
    *data = p;
    *size = sz;
    return 0;
}

int archive_member_map(Archive *ar, ArchiveMember *m) {
    if (m->mapped) return 0;
    if (!ar->thin) {
        m->mapped = 1;
        return 0;
    }
    if (thin_read_member(ar->path, m->name, &m->data, &m->size,
                         &m->map_dev, &m->map_ino, &m->map_mtime_ns) < 0)
        return -1;
    m->map_stat_ok = 1;
    m->mapped = 1;
    return 0;
}
