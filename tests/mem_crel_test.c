#define _GNU_SOURCE
#include "tld_mem.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static uint8_t *read_all(const char *path, size_t *size) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "cannot open %s: %s\n", path, strerror(errno));
        exit(2);
    }
    off_t end = lseek(fd, 0, SEEK_END);
    if (end < 0) { close(fd); exit(2); }
    lseek(fd, 0, SEEK_SET);
    uint8_t *buf = malloc((size_t)end ? (size_t)end : 1);
    size_t got = 0;
    while (got < (size_t)end) {
        ssize_t r = read(fd, buf + got, (size_t)end - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "read %s: %s\n", path, strerror(errno));
            exit(2);
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    *size = got;
    return buf;
}

static int write_all(int fd, const uint8_t *p, size_t n) {
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static int run_image(const TldMemImage *img) {
    int fd = memfd_create("tld-mem-crel-test", MFD_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "memfd_create failed: %s\n", strerror(errno));
        exit(2);
    }
    if (write_all(fd, img->data, img->size) < 0) {
        fprintf(stderr, "write memfd failed: %s\n", strerror(errno));
        exit(2);
    }
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "fork failed: %s\n", strerror(errno));
        exit(2);
    }
    if (pid == 0) {
        char *argv[] = { (char *)"mem-crel-image", NULL };
        fexecve(fd, argv, environ);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) {
        fprintf(stderr, "waitpid failed: %s\n", strerror(errno));
        exit(2);
    }
    close(fd);
    if (!WIFEXITED(st)) {
        fprintf(stderr, "output did not exit normally\n");
        exit(1);
    }
    return WEXITSTATUS(st);
}

/* An in-memory object whose diagnostic name points at an unrelated file of the
   same size on disk: the link must use the buffer it was handed, not the path. */
int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s OBJ DECOY\n", argv[0]);
        return 2;
    }
    size_t size = 0;
    uint8_t *buf = read_all(argv[1], &size);

    int fd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        fprintf(stderr, "cannot create %s: %s\n", argv[2], strerror(errno));
        return 2;
    }
    uint8_t *decoy = malloc(size ? size : 1);
    memset(decoy, 0xcc, size);
    if (write_all(fd, decoy, size) < 0) {
        fprintf(stderr, "cannot fill %s\n", argv[2]);
        return 2;
    }
    close(fd);

    TldMemObj obj = { .data = buf, .size = size, .name = argv[2] };
    TldMemImage img = {0};
    int rc = tld_link_memory(&obj, 1, 0, &img);
    if (rc != TLD_MEM_OK) {
        fprintf(stderr, "tld_link_memory failed: %s\n", tld_mem_error());
        return 1;
    }
    int code = run_image(&img);
    if (code != 42) {
        fprintf(stderr, "output exited %d, want 42\n", code);
        return 1;
    }
    tld_mem_free(&img);
    free(decoy);
    free(buf);
    printf("mem crel ok\n");
    return 0;
}
