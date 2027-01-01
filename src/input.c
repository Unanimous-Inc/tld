#include "tld.h"
#include <stdatomic.h>
#include <pthread.h>
#include <zlib.h>
#include <zstd.h>

#ifndef SHT_CREL
#define SHT_CREL 0x40000014
#endif

static int read_file(const char *path, uint8_t **data, size_t *size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) < 0) { close(fd); return -1; }
    size_t sz = (size_t)st.st_size;
    uint8_t *p = mmap(NULL, sz ? sz : 1, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (p == MAP_FAILED) return -1;
    madvise(p, sz, MADV_WILLNEED);
    *data = p;
    *size = sz;
    return 0;
}

#define SECNAME_CACHE_SIZE 1024
#define SECNAME_CACHE_MAX 32

typedef struct {
    uint32_t hash;
    int16_t outsec; /* -2 = no name match, -1 = explicitly excluded */
    uint8_t used;
    char name[SECNAME_CACHE_MAX];
} SecNameEntry;

static _Thread_local SecNameEntry secname_cache[SECNAME_CACHE_SIZE];

static int outsec_for_name_raw(const char *name) {
    if (name[0] == '.') {
        switch (name[1]) {
        case 't':
            if (strncmp(name, ".text", 5) == 0 && (name[5] == 0 || name[5] == '.'))
                return OS_TEXT;
            if (strcmp(name, ".toc") == 0) return OS_GOT;
            break;
        case 'g':
            if (strncmp(name, ".gnu.linkonce.t.", 16) == 0) return OS_TEXT;
            if (strncmp(name, ".gnu.linkonce.r.", 16) == 0) return OS_RODATA;
            if (strncmp(name, ".gnu.linkonce.d.", 16) == 0) return OS_DATA;
            if (strncmp(name, ".gcc_except_table", 17) == 0) return OS_RODATA;
            if (strcmp(name, ".got") == 0) return OS_GOT;
            break;
        case 'i':
            if (strcmp(name, ".init") == 0) return OS_INIT;
            if (strncmp(name, ".init_array", 11) == 0) return OS_INIT_ARRAY;
            break;
        case 'f':
            if (strcmp(name, ".fini") == 0) return OS_FINI;
            if (strncmp(name, ".fini_array", 11) == 0) return OS_FINI_ARRAY;
            break;
        case 'r':
            if (strncmp(name, ".rodata", 7) == 0 && (name[7] == 0 || name[7] == '.'))
                return OS_RODATA;
            break;
        case 'e':
            if (strncmp(name, ".eh_frame", 9) == 0) {
                if (strcmp(name, ".eh_frame_hdr") == 0) return -1;
                if (strcmp(name, ".eh_frame") == 0) return OS_EH_FRAME;
                return -1;
            }
            break;
        case 'd':
            if (strncmp(name, ".data.rel.ro", 12) == 0) return OS_DATA_REL_RO;
            if (strncmp(name, ".data", 5) == 0 && (name[5] == 0 || name[5] == '.'))
                return OS_DATA;
            if (strncmp(name, ".dtors", 6) == 0) return OS_FINI_ARRAY;
            break;
        case 's':
            if (strncmp(name, ".sdata", 6) == 0) return OS_DATA;
            if (strncmp(name, ".sbss", 5) == 0) return OS_BSS;
            break;
        case 'b':
            if (strncmp(name, ".bss", 4) == 0 && (name[4] == 0 || name[4] == '.'))
                return OS_BSS;
            break;
        case 'p':
            if (strncmp(name, ".preinit_array", 14) == 0) return OS_PREINIT_ARRAY;
            break;
        case 'c':
            if (strncmp(name, ".ctors", 6) == 0) return OS_INIT_ARRAY;
            break;
        case 'n':
            if (strncmp(name, ".note.gnu.build-id", 18) == 0) return OS_NOTE_BUILDID;
            if (strncmp(name, ".note", 5) == 0) return OS_NOTE_PROPERTY;
            break;
        default:
            break;
        }
    }
    return -2;
}

static uint32_t secname_hash(const char *s) {
    uint32_t h = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= *p;
        h *= 16777619u;
    }
    return h;
}

/* The common output-section prefixes (`.text*`, `.rodata*`, `.data*`,
   `.bss*`, `.eh_frame*`) classify directly on the name from the shstrtab
   view. Names that miss those always-frequent cases repeat across the
   objects in a link, so memoize their classification per thread. */
static int classify_secname(const char *name) {
    if (name[0] == '.') {
        switch (name[1]) {
        case 't':
            if (strncmp(name, ".text", 5) == 0 && (name[5] == 0 || name[5] == '.'))
                return OS_TEXT;
            break;
        case 'r':
            if (strncmp(name, ".rodata", 7) == 0 && (name[7] == 0 || name[7] == '.'))
                return OS_RODATA;
            break;
        case 'd':
            if (strncmp(name, ".data.rel.ro", 12) == 0) return OS_DATA_REL_RO;
            if (strncmp(name, ".data", 5) == 0 && (name[5] == 0 || name[5] == '.'))
                return OS_DATA;
            break;
        case 'b':
            if (strncmp(name, ".bss", 4) == 0 && (name[4] == 0 || name[4] == '.'))
                return OS_BSS;
            break;
        case 'e':
            if (strncmp(name, ".eh_frame", 9) == 0) {
                if (strcmp(name, ".eh_frame_hdr") == 0) return -1;
                if (strcmp(name, ".eh_frame") == 0) return OS_EH_FRAME;
                return -1;
            }
            break;
        default:
            break;
        }
    }
    size_t len = strnlen(name, SECNAME_CACHE_MAX);
    if (len >= SECNAME_CACHE_MAX) return outsec_for_name_raw(name);
    uint32_t hash = secname_hash(name);
    unsigned mask = SECNAME_CACHE_SIZE - 1;
    unsigned idx = hash & mask;
    for (unsigned probe = 0; probe < 8; probe++, idx = (idx + 1) & mask) {
        SecNameEntry *e = &secname_cache[idx];
        if (!e->used) {
            int r = outsec_for_name_raw(name);
            e->hash = hash;
            e->outsec = (int16_t)r;
            memcpy(e->name, name, len + 1);
            e->used = 1;
            return r;
        }
        if (e->hash == hash && memcmp(e->name, name, len + 1) == 0)
            return e->outsec;
    }
    return outsec_for_name_raw(name);
}

int outsec_for_input(const char *name, uint64_t flags, uint32_t type) {
    if (!(flags & SHF_ALLOC)) return -1;
    if (flags & SHF_EXCLUDE) return -1;
    if (flags & SHF_TLS) {
        if (type == SHT_NOBITS || strncmp(name, ".tbss", 5) == 0) return OS_TBSS;
        return OS_TDATA;
    }
    if ((flags & SHF_EXECINSTR) && (flags & SHF_WRITE)) return OS_RWX;
    if (type == SHT_NOBITS) return OS_BSS;
    if (type == SHT_INIT_ARRAY) return OS_INIT_ARRAY;
    if (type == SHT_FINI_ARRAY) return OS_FINI_ARRAY;
    if (type == SHT_PREINIT_ARRAY) return OS_PREINIT_ARRAY;

    int r = classify_secname(name);
    if (r != -2) return r;

    if (flags & SHF_EXECINSTR) return OS_TEXT;
    if (flags & SHF_WRITE) return OS_DATA;
    return OS_RODATA;
}

static int input_is_debug_section(const char *name) {
    return strncmp(name, ".debug", 6) == 0 || strncmp(name, ".zdebug", 7) == 0;
}

static void be_swap(uint8_t *p, size_t n) {
    for (size_t i = 0; i < n / 2; i++) {
        uint8_t t = p[i];
        p[i] = p[n - 1 - i];
        p[n - 1 - i] = t;
    }
}

static uint16_t be16_dec(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t be32_dec(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static uint64_t be64_dec(const uint8_t *p) {
    return ((uint64_t)be32_dec(p) << 32) | be32_dec(p + 4);
}

/* Rewrite a big-endian ELF image in place into native (little-endian)
   metadata so the shared pipeline can parse it. Section contents keep their
   original byte order; the target backend emits big-endian values. */
static void be_normalize(InputFile *f) {
    uint8_t *copy = xmalloc(f->size ? f->size : 1);
    memcpy(copy, f->data, f->size);
    f->data = copy;
    f->data_mmap = 0;
    uint8_t *d = copy;
    uint64_t shoff = be64_dec(d + 40);
    uint16_t shentsize = be16_dec(d + 58);
    uint16_t shnum = be16_dec(d + 60);

    be_swap(d + 16, 2);
    be_swap(d + 18, 2);
    be_swap(d + 20, 4);
    be_swap(d + 24, 8);
    be_swap(d + 32, 8);
    be_swap(d + 40, 8);
    be_swap(d + 48, 4);
    be_swap(d + 52, 2);
    be_swap(d + 54, 2);
    be_swap(d + 56, 2);
    be_swap(d + 58, 2);
    be_swap(d + 60, 2);
    be_swap(d + 62, 2);

    if (shoff + (uint64_t)shnum * shentsize > f->size) return;
    for (uint16_t i = 0; i < shnum; i++) {
        uint8_t *sh = d + shoff + (uint64_t)i * shentsize;
        be_swap(sh + 0, 4);
        be_swap(sh + 4, 4);
        be_swap(sh + 8, 8);
        be_swap(sh + 16, 8);
        be_swap(sh + 24, 8);
        be_swap(sh + 32, 8);
        be_swap(sh + 40, 4);
        be_swap(sh + 44, 4);
        be_swap(sh + 48, 8);
        be_swap(sh + 56, 8);
    }
    for (uint16_t i = 0; i < shnum; i++) {
        Elf64_Shdr *sh = (Elf64_Shdr *)(d + shoff + (uint64_t)i * shentsize);
        if (sh->sh_type == SHT_NOBITS || sh->sh_size == 0) continue;
        if (sh->sh_offset + sh->sh_size > f->size) continue;
        uint8_t *p = d + sh->sh_offset;
        size_t n = sh->sh_size;
        switch (sh->sh_type) {
        case SHT_SYMTAB:
        case SHT_DYNSYM:
            for (size_t k = 0; k + 24 <= n; k += 24) {
                be_swap(p + k + 0, 4);
                be_swap(p + k + 6, 2);
                be_swap(p + k + 8, 8);
                be_swap(p + k + 16, 8);
            }
            break;
        case SHT_RELA:
            for (size_t k = 0; k + 24 <= n; k += 24) {
                be_swap(p + k + 0, 8);
                be_swap(p + k + 8, 8);
                be_swap(p + k + 16, 8);
            }
            break;
        case SHT_REL:
            for (size_t k = 0; k + 16 <= n; k += 16) {
                be_swap(p + k + 0, 8);
                be_swap(p + k + 8, 8);
            }
            break;
        case SHT_DYNAMIC:
            for (size_t k = 0; k + 16 <= n; k += 16) {
                be_swap(p + k + 0, 8);
                be_swap(p + k + 8, 8);
            }
            break;
        case SHT_HASH:
            for (size_t k = 0; k + 4 <= n; k += 4) be_swap(p + k, 4);
            break;
        case SHT_GNU_HASH: {
            if (n < 16) break;
            uint32_t bloom_size = be32_dec(p + 8);
            be_swap(p + 0, 4);
            be_swap(p + 4, 4);
            be_swap(p + 8, 4);
            be_swap(p + 12, 4);
            size_t off = 16;
            for (uint32_t k = 0; k < bloom_size && off + 8 <= n; k++, off += 8)
                be_swap(p + off, 8);
            for (; off + 4 <= n; off += 4) be_swap(p + off, 4);
            break;
        }
        case SHT_GROUP:
        case SHT_SYMTAB_SHNDX:
            for (size_t k = 0; k + 4 <= n; k += 4) be_swap(p + k, 4);
            break;
        case SHT_GNU_versym:
            for (size_t k = 0; k + 2 <= n; k += 2) be_swap(p + k, 2);
            break;
        case SHT_GNU_verdef: {
            size_t off = 0;
            while (off + 20 <= n) {
                uint8_t *vd = p + off;
                uint16_t cnt = be16_dec(vd + 6);
                uint32_t aux = be32_dec(vd + 12);
                uint32_t next = be32_dec(vd + 16);
                be_swap(vd + 0, 2);
                be_swap(vd + 2, 2);
                be_swap(vd + 4, 2);
                be_swap(vd + 6, 2);
                be_swap(vd + 8, 4);
                be_swap(vd + 12, 4);
                be_swap(vd + 16, 4);
                size_t voff = off + aux;
                for (uint16_t k = 0; k < cnt && voff + 8 <= n; k++) {
                    uint32_t vnext = be32_dec(p + voff + 4);
                    be_swap(p + voff + 0, 4);
                    be_swap(p + voff + 4, 4);
                    if (!vnext) break;
                    voff += vnext;
                }
                if (!next) break;
                off += next;
            }
            break;
        }
        default:
            break;
        }
    }
}

static int crel_uleb(const uint8_t **pp, const uint8_t *end, uint64_t *out) {
    const uint8_t *p = *pp;
    uint64_t v = 0;
    int shift = 0;
    for (;;) {
        if (p >= end || shift > 63) return 0;
        uint8_t b = *p++;
        v |= (uint64_t)(b & 0x7f) << shift;
        if (!(b & 0x80)) break;
        shift += 7;
    }
    *pp = p;
    *out = v;
    return 1;
}

static int crel_sleb(const uint8_t **pp, const uint8_t *end, int64_t *out) {
    const uint8_t *p = *pp;
    uint64_t v = 0;
    int shift = 0;
    uint8_t b = 0;
    for (;;) {
        if (p >= end || shift > 63) return 0;
        b = *p++;
        v |= (uint64_t)(b & 0x7f) << shift;
        shift += 7;
        if (!(b & 0x80)) break;
    }
    if (shift < 64 && (b & 0x40)) v |= ~(uint64_t)0 << shift;
    *pp = p;
    *out = (int64_t)v;
    return 1;
}

/* Expand SHT_CREL sections into standard SHT_RELA sections appended to the
   file image, so every relocation pass sees ordinary Elf64_Rela arrays. */
static int crel_implicit_width(uint16_t machine, uint32_t type) {
    if (machine == EM_X86_64) {
        switch (type) {
        case R_X86_64_64:
        case R_X86_64_PC64:
            return 8;
        case R_X86_64_PC32:
        case R_X86_64_PLT32:
        case R_X86_64_32:
        case R_X86_64_32S:
        case R_X86_64_GOTPCREL:
        case R_X86_64_GOTPCRELX:
        case R_X86_64_REX_GOTPCRELX:
        case R_X86_64_GOTTPOFF:
        case R_X86_64_DTPOFF32:
        case R_X86_64_TPOFF32:
            return 4;
        case R_X86_64_16:
        case R_X86_64_PC16:
            return 2;
        case R_X86_64_8:
        case R_X86_64_PC8:
            return 1;
        default:
            return 0;
        }
    }
    if (machine == EM_AARCH64) {
        switch (type) {
        case R_AARCH64_ABS64:
        case R_AARCH64_PREL64:
            return 8;
        case R_AARCH64_ABS32:
        case R_AARCH64_PREL32:
            return 4;
        case R_AARCH64_ABS16:
        case R_AARCH64_PREL16:
            return 2;
        default:
            return 0;
        }
    }
    return 0;
}

static int64_t crel_read_addend(const uint8_t *p, int width) {
    if (width == 1) return (int8_t)p[0];
    if (width == 2) return (int16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
    if (width == 4) {
        uint32_t v = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                     ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
        return (int32_t)v;
    }
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return (int64_t)v;
}

/* The private mapping an input was read into is replaced by the expanded
   layout; the old range is released once every input has been parsed so
   repeated paths that share one mapping stay valid while they are parsed. */
static pthread_mutex_t oldmap_mu = PTHREAD_MUTEX_INITIALIZER;
static uint8_t **old_maps;
static size_t *old_map_sizes;
static size_t n_old_maps, cap_old_maps;

#define MAX_FILE_BACKED 65536
static pthread_once_t file_backed_once = PTHREAD_ONCE_INIT;
static size_t file_backed_cap;
static void init_file_backed_cap(void) {
    file_backed_cap = 16384;
    FILE *f = fopen("/proc/sys/vm/max_map_count", "r");
    if (f) {
        long v = 0;
        if (fscanf(f, "%ld", &v) == 1 && v > 0) {
            size_t cap = (size_t)v / 4;
            if (cap < 4096) cap = 4096;
            if (cap > MAX_FILE_BACKED) cap = MAX_FILE_BACKED;
            file_backed_cap = cap;
        }
        fclose(f);
    }
}
static _Atomic size_t file_backed_count;
static int file_backed_slots_available(void) {
    pthread_once(&file_backed_once, init_file_backed_cap);
    size_t c = atomic_fetch_add(&file_backed_count, 1);
    return c < file_backed_cap;
}

static void input_defer_unmap(uint8_t *p, size_t n) {
    long pgsz_l = sysconf(_SC_PAGESIZE);
    size_t pgsz = pgsz_l > 0 ? (size_t)pgsz_l : 4096;
    if (!p || n == 0 || ((uintptr_t)p & (pgsz - 1)) != 0) return;
    pthread_mutex_lock(&oldmap_mu);
    for (size_t i = 0; i < n_old_maps; i++) {
        if (old_maps[i] == p) { pthread_mutex_unlock(&oldmap_mu); return; }
    }
    if (n_old_maps == cap_old_maps) {
        cap_old_maps = cap_old_maps ? cap_old_maps * 2 : 128;
        old_maps = xrealloc(old_maps, cap_old_maps * sizeof(*old_maps));
        old_map_sizes = xrealloc(old_map_sizes, cap_old_maps * sizeof(*old_map_sizes));
    }
    old_maps[n_old_maps] = p;
    old_map_sizes[n_old_maps] = n;
    n_old_maps++;
    pthread_mutex_unlock(&oldmap_mu);
}

void input_release_old_maps(void) {
    pthread_mutex_lock(&oldmap_mu);
    for (size_t i = 0; i < n_old_maps; i++)
        if (old_maps[i] && old_map_sizes[i]) munmap(old_maps[i], old_map_sizes[i]);
    n_old_maps = 0;
    pthread_mutex_unlock(&oldmap_mu);
}

static void crel_expand(InputFile *f) {
    int ncrel = 0;
    for (int i = 0; i < f->nisec; i++)
        if (f->shdrs[i].sh_type == SHT_CREL) ncrel++;
    if (!ncrel) return;

    uint64_t *counts = xcalloc((size_t)f->nisec, sizeof(uint64_t));
    size_t total = 0;
    for (int i = 0; i < f->nisec; i++) {
        Elf64_Shdr *sh = &f->shdrs[i];
        if (sh->sh_type != SHT_CREL) continue;
        if (sh->sh_offset > f->size || sh->sh_size > f->size - sh->sh_offset)
            die("%s: truncated CREL section %s", f->path, f->shstr ? f->shstr + sh->sh_name : "");
        const uint8_t *p = f->data + sh->sh_offset;
        const uint8_t *end = p + sh->sh_size;
        uint64_t hdr;
        if (!crel_uleb(&p, end, &hdr)) die("%s: malformed CREL section", f->path);
        counts[i] = hdr / 8;
        if (counts[i] > (SIZE_MAX / sizeof(Elf64_Rela)) - total)
            die("%s: CREL relocation count overflow", f->path);
        total += (size_t)counts[i];
    }
    size_t rela_bytes = total * sizeof(Elf64_Rela);
    long pgsz_l = sysconf(_SC_PAGESIZE);
    size_t pgsz = pgsz_l > 0 ? (size_t)pgsz_l : 4096;
    size_t rela_off = (size_t)ALIGN_UP(f->size, pgsz);
    size_t shoff = (rela_off + rela_bytes + 7) & ~(size_t)7;
    size_t shbytes = (size_t)f->nisec * sizeof(Elf64_Shdr);
    size_t map_len = (size_t)ALIGN_UP(shoff + shbytes, pgsz);
    uint8_t *buf = mmap(NULL, map_len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) die("mmap: %s", strerror(errno));
    int file_backed = 0;
    /* Each file-backed expansion costs two mappings; small objects and links
       with tens of thousands of inputs stay on the copy path so the link
       cannot run into vm.max_map_count. */
    if (f->data_mmap && (!f->is_archive_member || f->map_path) && !f->be &&
        f->size >= 32768u && file_backed_slots_available()) {
        int ffd = open(f->map_path ? f->map_path : f->path, O_RDONLY | O_CLOEXEC);
        if (ffd >= 0) {
            struct stat st;
            if (fstat(ffd, &st) == 0 && (size_t)st.st_size == f->size &&
                (uint64_t)st.st_dev == f->map_dev && (uint64_t)st.st_ino == f->map_ino &&
                (int64_t)st.st_mtim.tv_sec * 1000000000 + (int64_t)st.st_mtim.tv_nsec ==
                    f->map_mtime_ns) {
                void *m = mmap(buf, f->size, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_FIXED, ffd, 0);
                if (m != MAP_FAILED) file_backed = 1;
            }
            close(ffd);
        }
    }
    if (!file_backed) {
        if (mmap(buf, f->size, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED)
            die("mmap: %s", strerror(errno));
        memcpy(buf, f->data, f->size);
    }
    if (mmap(buf + rela_off, map_len - rela_off, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED)
        die("mmap: %s", strerror(errno));
    const uint8_t *old_data = f->data;
    size_t old_size = f->size;
    int old_was_mmap = f->data_mmap;
    Elf64_Shdr *old_shdrs = f->shdrs;
    Elf64_Shdr *nsh = (Elf64_Shdr *)(buf + shoff);
    memcpy(nsh, old_shdrs, shbytes);
    size_t off = rela_off;
    for (int i = 0; i < f->nisec; i++) {
        Elf64_Shdr *sh = &old_shdrs[i];
        if (sh->sh_type != SHT_CREL) continue;
        size_t n = (size_t)counts[i];
        Elf64_Rela *out = (Elf64_Rela *)(buf + off);
        const uint8_t *p = old_data + sh->sh_offset;
        const uint8_t *end = p + sh->sh_size;
        uint64_t hdr;
        if (!crel_uleb(&p, end, &hdr)) die("%s: malformed CREL section", f->path);
        unsigned flagbits = (hdr & 4) ? 3 : 2;
        unsigned shift = (unsigned)(hdr % 4);
        int explicit_addend = (hdr & 4) != 0;
        uint64_t cur_off = 0;
        int64_t cur_add = 0, cur_sym = 0, cur_type = 0;
        for (size_t k = 0; k < n; k++) {
            if (p >= end) die("%s: truncated CREL entry", f->path);
            uint8_t b = *p++;
            cur_off += b >> flagbits;
            if (b >= 0x80) {
                uint64_t hi;
                if (!crel_uleb(&p, end, &hi)) die("%s: truncated CREL offset", f->path);
                cur_off += (hi << (7 - flagbits)) - ((uint64_t)0x80 >> flagbits);
            }
            int64_t d;
            if (b & 1) {
                if (!crel_sleb(&p, end, &d)) die("%s: truncated CREL symbol", f->path);
                cur_sym += d;
            }
            if (b & 2) {
                if (!crel_sleb(&p, end, &d)) die("%s: truncated CREL type", f->path);
                cur_type += d;
            }
            if (explicit_addend && (b & 4)) {
                if (!crel_sleb(&p, end, &d)) die("%s: truncated CREL addend", f->path);
                cur_add += d;
            }
            uint64_t roff = cur_off << shift;
            int64_t radd = cur_add;
            if (!explicit_addend) {
                int width = crel_implicit_width(f->ehdr->e_machine, (uint32_t)cur_type);
                if (!width)
                    die("%s: unsupported CREL implicit-addend relocation type %u",
                        f->path, (uint32_t)cur_type);
                if (sh->sh_info >= (uint32_t)f->nisec)
                    die("%s: CREL relocation targets missing section", f->path);
                Elf64_Shdr *tsh = &old_shdrs[sh->sh_info];
                if (tsh->sh_type == SHT_NOBITS || tsh->sh_offset > f->size ||
                    tsh->sh_size > f->size - tsh->sh_offset ||
                    roff > tsh->sh_size || tsh->sh_size - roff < (uint64_t)width)
                    die("%s: CREL implicit addend out of range", f->path);
                radd = crel_read_addend(old_data + tsh->sh_offset + roff, width);
            }
            out[k].r_offset = roff;
            out[k].r_info = ((uint64_t)(uint32_t)cur_sym << 32) | (uint32_t)cur_type;
            out[k].r_addend = radd;
        }
        nsh[i].sh_type = SHT_RELA;
        nsh[i].sh_offset = off;
        nsh[i].sh_size = n * sizeof(Elf64_Rela);
        nsh[i].sh_entsize = sizeof(Elf64_Rela);
        nsh[i].sh_addralign = 8;
        off += n * sizeof(Elf64_Rela);
    }
    free(counts);
    size_t stroff = 0;
    int shstr_in_data = f->shstr &&
        (const uint8_t *)f->shstr >= old_data &&
        (const uint8_t *)f->shstr <= old_data + f->size;
    if (shstr_in_data) stroff = (size_t)((const uint8_t *)f->shstr - old_data);
    f->data = buf;
    f->size = shoff + shbytes;
    f->data_mmap = 0;
    if (old_was_mmap && old_size) {
        if (f->map_shared) input_defer_unmap((uint8_t *)old_data, old_size);
        else munmap((void *)old_data, old_size);
    }
    f->shdrs = nsh;
    f->ehdr = (Elf64_Ehdr *)buf;
    if (shstr_in_data) f->shstr = (const char *)(buf + stroff);
    f->ehdr->e_shoff = shoff;
    f->ehdr->e_shentsize = sizeof(Elf64_Shdr);
}

static size_t comdat_expected;

int parse_elf_file(InputFile *f) {
    if (f->size < sizeof(Elf64_Ehdr)) die("%s: file too small", f->path);
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)f->data;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0)
        die("%s: not an ELF file", f->path);
    if (eh->e_ident[EI_CLASS] != ELFCLASS64)
        die("%s: only 64-bit ELF is supported", f->path);
    int in_be = eh->e_ident[EI_DATA] == ELFDATA2MSB;
    if (eh->e_ident[EI_DATA] != ELFDATA2LSB && !in_be)
        die("%s: unsupported ELF endianness %u", f->path, eh->e_ident[EI_DATA]);
    const uint8_t *raw = f->data;
    uint16_t raw_mach = in_be ? be16_dec(raw + 18)
                              : (uint16_t)(raw[18] | (raw[19] << 8));
    f->be = in_be;
    if (in_be) {
        if (raw_mach == EM_S390) {
            be_normalize(f);
        } else if (raw_mach == EM_PPC64) {
            ppc64_normalize_be(f);
        } else if (raw_mach == EM_SPARCV9) {
            elf64_be_normalize(f);
        } else {
            die("%s: unsupported big-endian ELF machine %u", f->path, raw_mach);
        }
        eh = (const Elf64_Ehdr *)f->data;
    }
    if (eh->e_machine != EM_X86_64 && eh->e_machine != EM_AARCH64 &&
        eh->e_machine != EM_LOONGARCH && eh->e_machine != EM_S390 &&
        eh->e_machine != EM_RISCV && eh->e_machine != EM_PPC64 &&
        eh->e_machine != EM_SPARCV9)
        die("%s: unsupported ELF machine %u", f->path, eh->e_machine);
    if (eh->e_machine == EM_SPARCV9 && !in_be)
        die("%s: SPARC64 objects must be big-endian", f->path);
    if (eh->e_machine == EM_PPC64 && (eh->e_flags & 3) != 2)
        die("%s: PowerPC64 ELFv1 ABI is not supported (build objects with -mabi=elfv2)",
            f->path);
    f->ehdr = (Elf64_Ehdr *)eh;

    if (eh->e_type == ET_REL) f->is_obj = 1;
    else if (eh->e_type == ET_DYN) f->is_dso = 1;
    else die("%s: unsupported ELF type %u", f->path, eh->e_type);

    uint32_t shnum = eh->e_shnum;
    uint32_t shstrndx = eh->e_shstrndx;
    if (eh->e_shoff != 0) {
        if (eh->e_shoff > f->size ||
            f->size - eh->e_shoff < sizeof(Elf64_Shdr) ||
            eh->e_shoff % 8 != 0)
            die("%s: section header table out of range", f->path);
        if (shnum == 0 || shstrndx == SHN_XINDEX) {
            const Elf64_Shdr *sh0 = (const Elf64_Shdr *)(f->data + eh->e_shoff);
            if (shnum == 0) shnum = (uint32_t)sh0->sh_size;
            if (shstrndx == SHN_XINDEX) shstrndx = sh0->sh_link;
        }
    }
    if (eh->e_shoff == 0 || shnum == 0) {
        if (f->is_dso) return 0;
        die("%s: object without section headers", f->path);
    }
    if ((uint64_t)shnum > (f->size - eh->e_shoff) / sizeof(Elf64_Shdr) ||
        shnum > INT32_MAX)
        die("%s: section header table out of range", f->path);
    f->shdrs = (Elf64_Shdr *)(f->data + eh->e_shoff);
    f->nisec = (int)shnum;
    if (shstrndx < shnum) {
        const Elf64_Shdr *ss = &f->shdrs[shstrndx];
        if (ss->sh_offset > f->size || ss->sh_size > f->size - ss->sh_offset)
            die("%s: section name table out of range", f->path);
        f->shstr = (const char *)(f->data + ss->sh_offset);
    } else {
        f->shstr = "";
    }

    if (f->is_obj) {
        crel_expand(f);
        f->isecs = thread_alloc((size_t)f->nisec * sizeof(InputSection));
        int xshndx_i = -1;
        int nrela = 0;
        const char *shstr = f->shstr;
        for (int i = 0; i < f->nisec; i++) {
            InputSection *is = &f->isecs[i];
            Elf64_Shdr *sh = &f->shdrs[i];
            if (sh->sh_type == SHT_RELA && sh->sh_entsize == sizeof(Elf64_Rela) &&
                sh->sh_info < (uint32_t)f->nisec)
                nrela++;
            is->file = f;
            is->index = i;
            is->relsec = -1;
            is->name = sh->sh_name && shstr ? shstr + sh->sh_name : "";
            is->flags = sh->sh_flags;
            is->type = sh->sh_type;
            is->size = sh->sh_size;
            is->align = sh->sh_addralign ? sh->sh_addralign : 1;
            is->entsize = sh->sh_entsize;
            is->outsec = -1;
            if (sh->sh_type == SHT_NOBITS) is->data = NULL;
            else is->data = f->data + sh->sh_offset;
            if ((sh->sh_flags & SHF_COMPRESSED) && !(sh->sh_flags & SHF_ALLOC) &&
                is->data && sh->sh_size >= sizeof(Elf64_Chdr)) {
                Elf64_Chdr *ch = (Elf64_Chdr *)is->data;
                size_t csize = sh->sh_size - sizeof(Elf64_Chdr);
                uint8_t *raw = xmalloc(ch->ch_size ? (size_t)ch->ch_size : 1);
                if (ch->ch_type == ELFCOMPRESS_ZLIB) {
                    uLongf dl = (uLongf)ch->ch_size;
                    int rc = uncompress(raw, &dl, is->data + sizeof(Elf64_Chdr), (uLong)csize);
                    if (rc != Z_OK || dl != ch->ch_size)
                        die("%s: corrupted compressed section %s", f->path, is->name);
                } else if (ch->ch_type == ELFCOMPRESS_ZSTD) {
                    size_t rc = ZSTD_decompress(raw, (size_t)ch->ch_size,
                                                is->data + sizeof(Elf64_Chdr), csize);
                    if (ZSTD_isError(rc) || rc != ch->ch_size)
                        die("%s: corrupted compressed section %s", f->path, is->name);
                } else {
                    die("%s: unsupported compression type %u in %s", f->path,
                        ch->ch_type, is->name);
                }
                is->data = raw;
                is->size = ch->ch_size;
                if (ch->ch_addralign) is->align = ch->ch_addralign;
                is->flags &= ~(uint64_t)SHF_COMPRESSED;
            }
            if (sh->sh_type == SHT_SYMTAB) {
                int compressed = (sh->sh_flags & SHF_COMPRESSED) && !(sh->sh_flags & SHF_ALLOC);
                /* A compressed table's sh_size is the on-disk (Chdr + payload)
                   size, so its entry count comes from the decompressed is->size. */
                size_t nsyms = sh->sh_entsize
                                   ? (compressed ? is->size : sh->sh_size) / sh->sh_entsize
                                   : 0;
                size_t sym_bytes = nsyms * sizeof(Elf64_Sym);
                if (compressed) {
                    if (sym_bytes > is->size)
                        die("%s: symbol table out of range", f->path);
                } else if (sh->sh_offset > f->size ||
                           sh->sh_size > f->size - sh->sh_offset ||
                           sym_bytes > sh->sh_size) {
                    die("%s: symbol table out of range", f->path);
                }
                f->syms = (Elf64_Sym *)is->data;
                f->nsyms = nsyms;
                f->nglobal_entries = sh->sh_info <= f->nsyms ? f->nsyms - sh->sh_info : f->nsyms;
                if (sh->sh_link < (uint32_t)f->nisec) {
                    Elf64_Shdr *ss = &f->shdrs[sh->sh_link];
                    if (ss->sh_offset > f->size || ss->sh_size > f->size - ss->sh_offset)
                        die("%s: string table out of range", f->path);
                    f->strtab = (const char *)(f->data + ss->sh_offset);
                    f->strtab_size = ss->sh_size;
                }
            }
            if (sh->sh_type == SHT_SYMTAB_SHNDX && xshndx_i < 0 &&
                sh->sh_link < (uint32_t)f->nisec &&
                f->shdrs[sh->sh_link].sh_type == SHT_SYMTAB &&
                f->shdrs[sh->sh_link].sh_offset <= f->size &&
                sh->sh_offset <= f->size) {
                xshndx_i = i;
            }
            if (sh->sh_type != SHT_NULL && sh->sh_type != SHT_SYMTAB &&
                sh->sh_type != SHT_STRTAB && sh->sh_type != SHT_RELA &&
                sh->sh_type != SHT_REL && sh->sh_type != SHT_GROUP) {
                if (sh->sh_flags & SHF_ALLOC) {
                    is->outsec = outsec_for_input(is->name, is->flags, is->type);
                } else if (input_is_debug_section(is->name) ||
                           (sh->sh_flags & SHF_COMPRESSED)) {
                    is->outsec = -2;
                }
            }
        }
        if (nrela) f->relas = xmalloc((size_t)nrela * sizeof(InputRela));
        for (int i = 0; i < f->nisec; i++) {
            Elf64_Shdr *sh = &f->shdrs[i];
            if (sh->sh_type != SHT_RELA || sh->sh_entsize != sizeof(Elf64_Rela)) continue;
            if (sh->sh_info >= (uint32_t)f->nisec) continue;
            InputSection *t = &f->isecs[sh->sh_info];
            InputRela *ir = &f->relas[f->nrela++];
            ir->rels = (const Elf64_Rela *)(f->data + sh->sh_offset);
            ir->target = t;
            ir->n = sh->sh_size / sizeof(Elf64_Rela);
            if (t->relsec < 0) {
                t->relsec = i;
            } else if (!t->reloc_sec) {
                t->reloc_sec = xmalloc(2 * sizeof(uint32_t));
                t->reloc_sec[0] = (uint32_t)t->relsec;
                t->reloc_sec[1] = (uint32_t)i;
                t->reloc_count = 2;
            } else {
                t->reloc_sec = xrealloc(t->reloc_sec,
                                        (size_t)(t->reloc_count + 1) * sizeof(uint32_t));
                t->reloc_sec[t->reloc_count++] = (uint32_t)i;
            }
        }
        if (!f->syms && f->nisec > 0) {
            /* object with no symbol table is effectively empty */
        }
        if (f->nsyms && !f->strtab) die("%s: symbol table without string table", f->path);
        if (f->syms && xshndx_i >= 0) {
            Elf64_Shdr *sh = &f->shdrs[xshndx_i];
            f->sym_xshndx = (const uint32_t *)(f->data + sh->sh_offset);
            f->sym_nxshndx = sh->sh_size / 4;
        }
        if (f->nsyms) {
            size_t ns = f->nsyms;
            uint8_t *mem = thread_alloc(ns * sizeof(Symbol *) + 2 * ns * sizeof(int) +
                                        ns * sizeof(uint64_t) + ns * sizeof(uint32_t));
            f->symmap = (Symbol **)mem;
            f->local_got = (int *)(mem + ns * sizeof(Symbol *));
            f->local_plt = f->local_got + ns;
            memset(f->local_got, 0xff, 2 * ns * sizeof(int));
            f->sym_hashes = (uint64_t *)(mem + ns * sizeof(Symbol *) + 2 * ns * sizeof(int));
            f->sym_lens = (uint32_t *)(f->sym_hashes + ns);
            for (size_t i = 1; i < ns; i++) {
                Elf64_Sym *es = &f->syms[i];
                if (es->st_name == 0) continue;
                if (ELF64_ST_BIND(es->st_info) == STB_LOCAL) continue;
                if (es->st_name >= f->strtab_size) continue;
                const char *nm = f->strtab + es->st_name;
                const char *end = memchr(nm, 0, f->strtab_size - es->st_name);
                if (!end) continue;
                size_t len = (size_t)(end - nm);
                f->sym_lens[i] = (uint32_t)len + 1;
                f->sym_hashes[i] = hash_bytes(nm, len);
            }
        }
        /* Collect GRP_COMDAT group signatures here, in the parallel parse, so
           registration only looks names up in the dedup table. */
        if (f->syms && f->strtab) {
            int ng = 0;
            for (int i = 0; i < f->nisec; i++)
                if (f->shdrs[i].sh_type == SHT_GROUP) ng++;
            if (ng) {
                ComdatGroup *cg = thread_alloc((size_t)ng * sizeof(ComdatGroup));
                int n = 0;
                for (int i = 0; i < f->nisec; i++) {
                    Elf64_Shdr *sh = &f->shdrs[i];
                    if (sh->sh_type != SHT_GROUP) continue;
                    if (sh->sh_size < 4) continue;
                    if (sh->sh_offset > f->size || sh->sh_size > f->size - sh->sh_offset)
                        die("%s: COMDAT group section out of range", f->path);
                    const uint8_t *gd = f->data + sh->sh_offset;
                    uint32_t flags;
                    memcpy(&flags, gd, 4);
                    if (!(flags & GRP_COMDAT)) continue;
                    if (sh->sh_info >= f->nsyms) continue;
                    Elf64_Sym *sig = &f->syms[sh->sh_info];
                    if (sig->st_name >= f->strtab_size ||
                        !memchr(f->strtab + sig->st_name, 0, f->strtab_size - sig->st_name))
                        die("%s: bad COMDAT group signature name", f->path);
                    const char *sname = f->strtab + sig->st_name;
                    uint64_t h = hash_bytes(sname, strlen(sname));
                    if (!h) h = 1;
                    cg[n].hash = h;
                    cg[n].name = sname;
                    cg[n].members = gd + 4;
                    cg[n].nmembers = (uint32_t)((sh->sh_size - 4) / 4);
                    n++;
                }
                if (n) {
                    f->comdat_groups = cg;
                    f->ncomdat_groups = n;
                    __atomic_add_fetch(&comdat_expected, (size_t)n, __ATOMIC_RELAXED);
                }
            }
        }
    } else {
        /* shared library: dynsym + dynstr */
        int dyn_i = -1;
        for (int i = 0; i < f->nisec; i++) {
            Elf64_Shdr *sh = &f->shdrs[i];
            if (sh->sh_type == SHT_GNU_HASH) {
                f->gnu_hash = f->data + sh->sh_offset;
                f->gnu_hash_size = sh->sh_size;
            } else if (sh->sh_type == SHT_HASH) {
                f->sysv_hash = (const uint32_t *)(f->data + sh->sh_offset);
                f->sysv_hash_size = sh->sh_size;
            } else if (sh->sh_type == SHT_GNU_versym) {
                if (sh->sh_offset > f->size || sh->sh_size > f->size - sh->sh_offset)
                    die("%s: version symbol section out of range", f->path);
                f->versym = (const uint16_t *)(f->data + sh->sh_offset);
                f->nversym = sh->sh_size / sizeof(uint16_t);
            } else if (sh->sh_type == SHT_GNU_verdef) {
                if (sh->sh_offset > f->size || sh->sh_size > f->size - sh->sh_offset)
                    die("%s: version definition section out of range", f->path);
                f->verdef = f->data + sh->sh_offset;
                f->verdef_size = sh->sh_size;
            } else if (sh->sh_type == SHT_DYNAMIC && dyn_i < 0) {
                dyn_i = i;
            }
            if (sh->sh_type == SHT_DYNSYM) {
                if (sh->sh_offset > f->size ||
                    (sh->sh_entsize && sh->sh_entsize != sizeof(Elf64_Sym))) {
                    f->dynsyms = NULL;
                    f->ndynsyms = 0;
                } else {
                    size_t avail = f->size - sh->sh_offset;
                    size_t n = sh->sh_size / sizeof(Elf64_Sym);
                    if (n > avail / sizeof(Elf64_Sym)) n = avail / sizeof(Elf64_Sym);
                    f->dynsyms = (Elf64_Sym *)(f->data + sh->sh_offset);
                    f->ndynsyms = n;
                }
                if (sh->sh_link < (uint32_t)f->nisec) {
                    Elf64_Shdr *ss = &f->shdrs[sh->sh_link];
                    if (ss->sh_offset <= f->size && ss->sh_size <= f->size - ss->sh_offset) {
                        f->dynstr = (const char *)(f->data + ss->sh_offset);
                        f->dynstr_size = ss->sh_size;
                    }
                }
            }
        }
        if (dyn_i >= 0 && f->dynstr) {
            for (int i = dyn_i; i < f->nisec; i++) {
                Elf64_Shdr *sh = &f->shdrs[i];
                if (sh->sh_type != SHT_DYNAMIC) continue;
                Elf64_Dyn *d = (Elf64_Dyn *)(f->data + sh->sh_offset);
                size_t n = sh->sh_entsize ? sh->sh_size / sh->sh_entsize : 0;
                for (size_t j = 0; j < n; j++) {
                    if (d[j].d_tag == DT_SONAME)
                        f->soname = f->dynstr + d[j].d_un.d_val;
                    else if (d[j].d_tag == DT_NULL) break;
                }
            }
        }
    }
    return 0;
}

InputFile *input_map_file(const char *path) {
    uint8_t *data;
    size_t size;
    if (read_file(path, &data, &size) < 0)
        die("cannot open %s: %s", path, strerror(errno));
    InputFile *f = arena_calloc(1, sizeof(InputFile));
    f->path = arena_strdup(path);
    f->data = data;
    f->size = size;
    return f;
}

InputFile *input_load_file(const char *path) {
    InputFile *f = input_map_file(path);
    parse_elf_file(f);
    return f;
}

uint32_t input_sym_shndx(const InputFile *f, const Elf64_Sym *es) {
    if (es->st_shndx == SHN_XINDEX && f->sym_xshndx) {
        size_t idx = (size_t)(es - f->syms);
        if (idx < f->sym_nxshndx) return f->sym_xshndx[idx];
    }
    return es->st_shndx;
}

InputFile *input_load_member(const uint8_t *data, size_t size, const char *name) {
    InputFile *f = arena_calloc(1, sizeof(InputFile));
    f->path = arena_strdup(name);
    if (((uintptr_t)data & 7) != 0 ||
        (size >= EI_NIDENT && data[EI_DATA] == ELFDATA2MSB)) {
        f->data = arena_alloc(size ? size : 1);
        if (size) memcpy(f->data, data, size);
    } else {
        f->data = (uint8_t *)data;
    }
    f->size = size;
    f->is_archive_member = 1;
    parse_elf_file(f);
    return f;
}

static uint64_t be32_at(const uint8_t *p) {
    return ((uint64_t)p[0] << 24) | ((uint64_t)p[1] << 16) | ((uint64_t)p[2] << 8) | p[3];
}

static uint64_t be64_at(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

Archive *archive_load_data(const char *path, uint8_t *data, size_t size, int whole) {
    if (!archive_magic(data, size))
        die("%s: not an archive", path);
    int thin = memcmp(data, "!<thin>\n", 8) == 0;
    Archive *ar = arena_calloc(1, sizeof(Archive));
    ar->path = arena_strdup(path);
    ar->data = data;
    ar->size = size;
    ar->thin = thin;
    ar->whole = whole;
    size_t off = 8;
    const char *longnames = NULL;
    size_t longnames_size = 0;
    int cap = 0;
    while (off + 60 <= size) {
        size_t hdr_off = off;
        const char *hdr = (const char *)(data + off);
        char raw[17];
        memcpy(raw, hdr, 16);
        raw[16] = 0;
        for (int i = 15; i >= 0 && raw[i] == ' '; i--) raw[i] = 0;
        char szbuf[11];
        memcpy(szbuf, hdr + 48, 10);
        szbuf[10] = 0;
        unsigned long long msz = strtoull(szbuf, NULL, 10);
        off += 60;
        if (strcmp(raw, "/") == 0 || strcmp(raw, "/SYM64/") == 0) {
            if (off + msz > size) die("%s: truncated archive member", path);
            if (!whole) {
                int sym64 = strcmp(raw, "/SYM64/") == 0;
                const uint8_t *st = data + off;
                size_t ent = sym64 ? 8 : 4;
                if (msz >= ent) {
                    uint64_t count = sym64 ? be64_at(st) : be32_at(st);
                    size_t hdr_sz = ent;
                    if (count > (msz - hdr_sz) / ent) count = (msz - hdr_sz) / ent;
                    size_t names_off = hdr_sz + (size_t)count * ent;
                    const char *names = (const char *)(st + names_off);
                    size_t names_left = msz - names_off;
                    ar->nsyms = (size_t)count;
                    ar->sym_offs = arena_alloc((size_t)count * sizeof(uint64_t));
                    ar->sym_names = arena_alloc((size_t)count * sizeof(char *));
                    size_t name_p = 0;
                    for (size_t j = 0; j < (size_t)count; j++) {
                        const uint8_t *ep = st + hdr_sz + j * ent;
                        ar->sym_offs[j] = sym64 ? be64_at(ep) : be32_at(ep);
                        if (name_p < names_left) {
                            ar->sym_names[j] = names + name_p;
                            size_t nl = strlen(names + name_p);
                            name_p += nl + 1;
                        } else {
                            ar->sym_names[j] = "";
                        }
                    }
                }
            }
            off += msz;
        } else if (strcmp(raw, "//") == 0) {
            if (off + msz > size) die("%s: truncated archive member", path);
            longnames = (const char *)(data + off);
            longnames_size = msz;
            off += msz;
        } else {
            if (!thin && off + msz > size) die("%s: truncated archive member", path);
            char *mname;
            if (raw[0] == '/' && raw[1] >= '0' && raw[1] <= '9') {
                size_t loff = strtoull(raw + 1, NULL, 10);
                const char *p = longnames + loff;
                size_t n = 0;
                while (loff + n < longnames_size && p[n] != '\n') n++;
                if (n && p[n - 1] == '/') n--;
                mname = arena_strndup(p, n);
            } else {
                size_t n = strlen(raw);
                if (n && raw[n - 1] == '/') n--;
                mname = arena_strndup(raw, n);
            }
            if (ar->nmembers == cap) {
                cap = cap ? cap * 2 : 16;
                ar->members = xrealloc(ar->members, cap * sizeof(ArchiveMember));
            }
            ArchiveMember *m = &ar->members[ar->nmembers++];
            memset(m, 0, sizeof(*m));
            m->name = mname;
            m->hdr_off = hdr_off;
            if (!thin) {
                m->data = data + off;
                m->size = msz;
                off += msz;
            }
        }
        if (off & 1) off++;
    }
    return ar;
}

Archive *archive_load(const char *path) {
    uint8_t *data;
    size_t size;
    if (read_file(path, &data, &size) < 0)
        die("cannot open %s: %s", path, strerror(errno));
    return archive_load_data(path, data, size, 0);
}

/* Signature table for COMDAT group deduplication.  Slots hold the group
   signature hash and a pointer to the name bytes in the mapped input.  The
   table is pre-sized from the group count parse_elf_file records and still
   grows for members parsed after the first call. */
typedef struct {
    uint64_t hash;
    const char *name;
} ComdatSlot;

static ComdatSlot *comdat_slots;
static size_t comdat_nb;

static size_t comdat_count;
static size_t comdat_scanned;

void comdat_reset(void) {
    if (comdat_slots) memset(comdat_slots, 0, comdat_nb * sizeof(ComdatSlot));
    comdat_count = 0;
    comdat_scanned = 0;
}

static void comdat_grow(void) {
    size_t new_nb = comdat_nb * 2;
    ComdatSlot *nn = xcalloc(new_nb, sizeof(ComdatSlot));
    for (size_t i = 0; i < comdat_nb; i++) {
        if (!comdat_slots[i].name) continue;
        size_t idx = (size_t)comdat_slots[i].hash & (new_nb - 1);
        while (nn[idx].name) idx = (idx + 1) & (new_nb - 1);
        nn[idx] = comdat_slots[i];
    }
    free(comdat_slots);
    comdat_slots = nn;
    comdat_nb = new_nb;
}

/* COMDAT group deduplication: discard later copies of a signature */
void comdat_dedup(Link *l) {
    if (!comdat_slots) {
        size_t want = comdat_expected + 1;
        size_t nb = 1 << 14;
        while (nb < want * 2) nb <<= 1;
        comdat_nb = nb;
        comdat_slots = xcalloc(nb, sizeof(ComdatSlot));
    }
    ComdatSlot *slots = comdat_slots;
    size_t nb = comdat_nb;
    for (size_t oi = comdat_scanned; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (f->comdat_done) continue;
        f->comdat_done = 1;
        for (int gi = 0; gi < f->ncomdat_groups; gi++) {
            if ((comdat_count + 1) * 2 > comdat_nb) {
                comdat_grow();
                slots = comdat_slots;
                nb = comdat_nb;
            }
            const ComdatGroup *g = &f->comdat_groups[gi];
            uint64_t h = g->hash;
            size_t idx = (size_t)h & (nb - 1);
            int seen = 0;
            while (slots[idx].name) {
                if (slots[idx].hash == h && strcmp(slots[idx].name, g->name) == 0) { seen = 1; break; }
                idx = (idx + 1) & (nb - 1);
            }
            if (!seen) {
                slots[idx].hash = h;
                slots[idx].name = g->name;
                comdat_count++;
            } else {
                const uint8_t *pm = g->members;
                for (uint32_t m = 0; m < g->nmembers; m++) {
                    uint32_t midx;
                    memcpy(&midx, pm + 4 * m, 4);
                    if (midx < (uint32_t)f->nisec) f->isecs[midx].discarded = 1;
                }
            }
        }
    }
    comdat_scanned = l->nordered;
}
