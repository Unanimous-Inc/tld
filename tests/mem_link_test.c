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

static int run_image(const TldMemImage *img, const char *what) {
    int fd = memfd_create("tld-mem-test", MFD_CLOEXEC);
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
        char *argv[] = { (char *)"mem-image", NULL };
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
        fprintf(stderr, "%s: output did not exit normally\n", what);
        exit(1);
    }
    return WEXITSTATUS(st);
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s OBJ1 OBJ2\n", argv[0]);
        return 2;
    }
    TldMemObj objs[2];
    for (int i = 0; i < 2; i++) {
        size_t sz = 0;
        uint8_t *buf = read_all(argv[i + 1], &sz);
        objs[i].data = buf;
        objs[i].size = sz;
        objs[i].name = argv[i + 1];
    }

    TldMemImage img = {0};
    int rc = tld_link_memory(objs, 2, 0, &img);
    if (rc != TLD_MEM_OK) {
        fprintf(stderr, "tld_link_memory(EXEC) failed: %s\n", tld_mem_error());
        return 1;
    }
    if (img.size < sizeof(Elf64_Ehdr) || memcmp(img.data, ELFMAG, SELFMAG) != 0) {
        fprintf(stderr, "EXEC output is not an ELF image\n");
        return 1;
    }
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)img.data;
    if (eh->e_type != ET_EXEC) {
        fprintf(stderr, "EXEC output has e_type %u, want ET_EXEC\n", eh->e_type);
        return 1;
    }
    int code = run_image(&img, "EXEC");
    if (code != 42) {
        fprintf(stderr, "EXEC output exited %d, want 42\n", code);
        return 1;
    }
    tld_mem_free(&img);

    /* A second link in the same process must start from a clean symbol table. */
    rc = tld_link_memory(objs, 2, TLD_MEM_PIE, &img);
    if (rc != TLD_MEM_OK) {
        fprintf(stderr, "tld_link_memory(PIE) failed: %s\n", tld_mem_error());
        return 1;
    }
    eh = (const Elf64_Ehdr *)img.data;
    if (eh->e_type != ET_DYN) {
        fprintf(stderr, "PIE output has e_type %u, want ET_DYN\n", eh->e_type);
        return 1;
    }
    code = run_image(&img, "PIE");
    if (code != 42) {
        fprintf(stderr, "PIE output exited %d, want 42\n", code);
        return 1;
    }
    tld_mem_free(&img);

    for (int i = 0; i < 2; i++) free((void *)objs[i].data);
    printf("mem link ok\n");
    return 0;
}
