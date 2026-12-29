#include "tld.h"
#include <sys/wait.h>
#include <dirent.h>

#define EXPORT __attribute__((visibility("default")))

static const char *const wrapper_names[] = {
    "ld", "ld.bfd", "ld.gold", "ld.lld", "ld.mold", "tld-ld",
};

static void self_path(char *out, size_t cap, const char *argv0) {
    ssize_t n = readlink("/proc/self/exe", out, cap - 1);
    if (n > 0) {
        out[n] = 0;
        return;
    }
    if (!realpath(argv0, out)) {
        snprintf(out, cap, "%s", argv0);
    }
}

static int install_wrappers(const char *dir, const char *self) {
    if (mkdir(dir, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "tld: cannot create %s: %s\n", dir, strerror(errno));
        return -1;
    }
    size_t dlen = strlen(dir);
    char *path = xmalloc(dlen + 32);
    for (size_t i = 0; i < ARRAY_SIZE(wrapper_names); i++) {
        snprintf(path, dlen + 32, "%s/%s", dir, wrapper_names[i]);
        unlink(path);
        if (symlink(self, path) != 0) {
            fprintf(stderr, "tld: cannot create %s: %s\n", path, strerror(errno));
            free(path);
            return -1;
        }
    }
    free(path);
    return 0;
}

static int remove_wrappers(const char *dir) {
    size_t dlen = strlen(dir);
    char *path = xmalloc(dlen + 32);
    for (size_t i = 0; i < ARRAY_SIZE(wrapper_names); i++) {
        snprintf(path, dlen + 32, "%s/%s", dir, wrapper_names[i]);
        unlink(path);
    }
    free(path);
    return rmdir(dir);
}

static int run_command(int argc, char **argv, const char *self) {
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp) tmp = "/tmp";
    char *dir = xmalloc(strlen(tmp) + 32);
    sprintf(dir, "%s/tld-run-XXXXXX", tmp);
    if (!mkdtemp(dir)) {
        fprintf(stderr, "tld: cannot create temp dir under %s: %s\n", tmp, strerror(errno));
        free(dir);
        return 1;
    }
    if (install_wrappers(dir, self) != 0) {
        remove_wrappers(dir);
        free(dir);
        return 1;
    }

    const char *oldpath = getenv("PATH");
    size_t need = strlen(dir) + (oldpath ? strlen(oldpath) : 0) + 2;
    char *newpath = xmalloc(need);
    if (oldpath && *oldpath) snprintf(newpath, need, "%s:%s", dir, oldpath);
    else snprintf(newpath, need, "%s", dir);

    char *ldpath = xmalloc(strlen(dir) + 8);
    sprintf(ldpath, "%s/ld", dir);

    setenv("PATH", newpath, 1);
    setenv("LD", ldpath, 1);
    setenv("TLD_WRAPPER_DIR", dir, 1);

    char **cmd = &argv[2];
    int ncmd = argc - 2;
    if (ncmd > 0 && (strcmp(cmd[0], "--") == 0)) {
        cmd++;
        ncmd--;
    }
    if (ncmd <= 0) {
        fprintf(stderr, "tld: -run needs a command\n");
        remove_wrappers(dir);
        free(dir); free(newpath); free(ldpath);
        return 2;
    }

    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "tld: fork: %s\n", strerror(errno));
        remove_wrappers(dir);
        free(dir); free(newpath); free(ldpath);
        return 1;
    }
    if (pid == 0) {
        execvp(cmd[0], cmd);
        fprintf(stderr, "tld: cannot run %s: %s\n", cmd[0], strerror(errno));
        _exit(errno == ENOENT ? 127 : 126);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) break;
    }
    remove_wrappers(dir);
    free(dir);
    free(newpath);
    free(ldpath);

    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}

/* Handles the mold-compatible driver integration modes:
 *   tld -run / --run COMMAND [ARG...]   run COMMAND with tld as the linker
 *   tld -B DIR / --wrapper-dir DIR      create a wrapper directory of ld symlinks
 * Returns 1 when the invocation was handled, 0 to continue with a normal link.
 */
EXPORT int tld_driver_try(int argc, char **argv, int *status);

int tld_driver_try(int argc, char **argv, int *status) {
    if (argc < 2) return 0;
    const char *a1 = argv[1];
    char self[PATH_MAX];
    self_path(self, sizeof self, argv[0]);

    if (strcmp(a1, "-run") == 0 || strcmp(a1, "--run") == 0) {
        *status = run_command(argc, argv, self);
        return 1;
    }
    if ((strcmp(a1, "-B") == 0 || strcmp(a1, "--wrapper-dir") == 0) &&
        argc == 3) {
        if (install_wrappers(argv[2], self) != 0) {
            *status = 1;
            return 1;
        }
        char rp[PATH_MAX];
        if (realpath(argv[2], rp)) printf("%s\n", rp);
        else printf("%s\n", argv[2]);
        *status = 0;
        return 1;
    }
    if (strncmp(a1, "--wrapper-dir=", 14) == 0) {
        if (install_wrappers(a1 + 14, self) != 0) {
            *status = 1;
            return 1;
        }
        printf("%s\n", a1 + 14);
        *status = 0;
        return 1;
    }
    return 0;
}
