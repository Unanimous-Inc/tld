#include "tld.h"

void dep_add_file(Link *l, const char *path) {
    for (size_t i = 0; i < l->ndep_files; i++) {
        if (strcmp(l->dep_files[i], path) == 0) return;
    }
    if (l->ndep_files == l->cap_dep_files) {
        l->cap_dep_files = l->cap_dep_files ? l->cap_dep_files * 2 : 32;
        l->dep_files = xrealloc(l->dep_files, l->cap_dep_files * sizeof(char *));
    }
    l->dep_files[l->ndep_files++] = xstrdup(path);
}

void write_dependency_file(Link *l) {
    const char *dest = l->opt.dependency_file;
    FILE *f = strcmp(dest, "-") == 0 ? stdout : fopen(dest, "w");
    if (!f) die("cannot open dependency file %s: %s", dest, strerror(errno));
    fputs(l->opt.output, f);
    fputc(':', f);
    for (size_t i = 0; i < l->ndep_files; i++) fprintf(f, " %s", l->dep_files[i]);
    fputc('\n', f);
    for (size_t i = 0; i < l->ndep_files; i++) fprintf(f, "\n%s:\n", l->dep_files[i]);
    if (f != stdout && fclose(f) != 0)
        die("cannot write dependency file %s: %s", dest, strerror(errno));
}
