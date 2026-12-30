#include "tld.h"

/* Normalize a path for use as a tar member name: drop leading slashes and
 * collapse current-directory components. */
static char *archive_name(const char *path) {
    while (*path == '/') path++;
    Buf b = {0};
    const char *p = path;
    while (*p) {
        const char *seg = p;
        while (*p && *p != '/') p++;
        size_t n = (size_t)(p - seg);
        if (n == 1 && seg[0] == '.') {
            /* skip */
        } else if (n > 0) {
            if (b.len) buf_append_u8(&b, '/');
            buf_append(&b, seg, n);
        }
        while (*p == '/') p++;
    }
    if (!b.len) buf_append_u8(&b, '.');
    buf_append_u8(&b, 0);
    return (char *)b.p;
}

static void tar_header(Buf *out, const char *name, size_t size) {
    char h[512];
    memset(h, 0, sizeof h);
    size_t nlen = strlen(name);
    if (nlen <= 100) {
        memcpy(h, name, nlen);
    } else {
        const char *split = NULL;
        for (size_t i = nlen - 1; i > 0; i--) {
            if (name[i] == '/' && i <= 155 && nlen - i - 1 <= 100) {
                split = name + i;
                break;
            }
        }
        if (split) {
            size_t plen = (size_t)(split - name);
            memcpy(h + 345, name, plen);
            memcpy(h, split + 1, nlen - plen - 1);
        } else {
            memcpy(h, name, 100);
        }
    }
    snprintf(h + 100, 8, "%07o", 0644);
    snprintf(h + 108, 8, "%07o", 0);
    snprintf(h + 116, 8, "%07o", 0);
    snprintf(h + 124, 12, "%011llo", (unsigned long long)size);
    snprintf(h + 136, 12, "%011llo", 0);
    memset(h + 148, ' ', 8);
    h[156] = '0';
    memcpy(h + 257, "ustar", 5);
    memcpy(h + 263, "00", 2);
    unsigned sum = 0;
    for (int i = 0; i < 512; i++) sum += (unsigned char)h[i];
    snprintf(h + 148, 7, "%06o", sum);
    h[154] = 0;
    h[155] = ' ';
    buf_append(out, h, 512);
}

static void tar_entry(Buf *out, const char *name, const void *data, size_t size) {
    char *nm = archive_name(name);
    tar_header(out, nm, size);
    free(nm);
    if (size) buf_append(out, data, size);
    size_t pad = (512 - (size % 512)) % 512;
    if (pad) {
        uint8_t z[512];
        memset(z, 0, pad);
        buf_append(out, z, pad);
    }
}

static int read_file(const char *path, Buf *b) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char chunk[65536];
    ssize_t n;
    while ((n = read(fd, chunk, sizeof chunk)) > 0) buf_append(b, chunk, (size_t)n);
    close(fd);
    return n < 0 ? -1 : 0;
}

static void append_arg(Buf *b, const char *arg) {
    bool quote = false;
    for (const char *p = arg; *p; p++) {
        if (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '"') {
            quote = true;
            break;
        }
    }
    if (!quote) {
        buf_append_str(b, arg);
    } else {
        buf_append_u8(b, '"');
        for (const char *p = arg; *p; p++) {
            if (*p != '"') buf_append_u8(b, (uint8_t)*p);
        }
        buf_append_u8(b, '"');
    }
    buf_append_u8(b, '\n');
}

void repro_write(Link *l) {
    Buf tar = {0};
    Buf cmd = {0};

    for (int i = 1; i < l->repro_argc; i++) {
        const char *a = l->repro_argv[i];
        if (strcmp(a, "--repro") == 0) continue;
        bool is_input = false;
        for (size_t k = 0; k < l->nrepro_inputs; k++) {
            if (strcmp(a, l->repro_inputs[k]) == 0) { is_input = true; break; }
        }
        if (is_input) {
            char *nm = archive_name(a);
            append_arg(&cmd, nm);
            free(nm);
        } else {
            append_arg(&cmd, a);
        }
    }
    tar_entry(&tar, "command", cmd.p, cmd.len);

    for (size_t i = 0; i < l->nrepro_inputs; i++) {
        const char *path = l->repro_inputs[i];
        Buf data = {0};
        if (read_file(path, &data) != 0) {
            warn("--repro: cannot read %s: %s", path, strerror(errno));
            free(data.p);
            continue;
        }
        tar_entry(&tar, path, data.p, data.len);
        free(data.p);
    }
    uint8_t zero[1024];
    memset(zero, 0, sizeof zero);
    buf_append(&tar, zero, sizeof zero);

    size_t olen = strlen(l->opt.output);
    char *path = xmalloc(olen + 5);
    sprintf(path, "%s.tar", l->opt.output);
    FILE *f = fopen(path, "wb");
    if (!f) {
        die("cannot open %s: %s", path, strerror(errno));
    }
    if (tar.len && fwrite(tar.p, 1, tar.len, f) != tar.len) {
        fclose(f);
        die("cannot write %s: %s", path, strerror(errno));
    }
    fclose(f);
    free(path);
    free(cmd.p);
    free(tar.p);
}
