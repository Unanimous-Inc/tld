#include "tld.h"
#include <dlfcn.h>
#include <glob.h>
#include <stdarg.h>

#ifndef SHT_LLVM_LTO
#define SHT_LLVM_LTO 0x6fff4c02u
#endif

/* Minimal copy of the GNU linker plugin ABI (plugin-api.h). */
enum ld_plugin_status {
    LDPS_OK = 0,
    LDPS_NO_SYMS,
    LDPS_BAD_HANDLE,
    LDPS_ERR
};
enum ld_plugin_output_file_type {
    LDPO_REL = 0,
    LDPO_EXEC,
    LDPO_DYN,
    LDPO_PIE
};
struct ld_plugin_input_file {
    const char *name;
    int fd;
    off_t offset;
    off_t filesize;
    void *handle;
};
struct ld_plugin_symbol {
    char *name;
    char *version;
    char def;
    char symbol_type;
    char section_kind;
    char unused;
    int visibility;
    uint64_t size;
    char *comdat_key;
    int resolution;
};
struct ld_plugin_section {
    const void *handle;
    unsigned int shndx;
};
enum ld_plugin_symbol_kind {
    LDPK_DEF = 0,
    LDPK_WEAKDEF,
    LDPK_UNDEF,
    LDPK_WEAKUNDEF,
    LDPK_COMMON
};
enum ld_plugin_symbol_visibility {
    LDPV_DEFAULT = 0,
    LDPV_PROTECTED,
    LDPV_INTERNAL,
    LDPV_HIDDEN
};
enum ld_plugin_symbol_resolution {
    LDPR_UNKNOWN = 0,
    LDPR_UNDEF,
    LDPR_PREVAILING_DEF,
    LDPR_PREVAILING_DEF_IRONLY,
    LDPR_PREEMPTED_REG,
    LDPR_PREEMPTED_IR,
    LDPR_RESOLVED_IR,
    LDPR_RESOLVED_EXEC,
    LDPR_RESOLVED_DYN,
    LDPR_PREVAILING_DEF_IRONLY_EXP
};
enum ld_plugin_level {
    LDPL_INFO = 0,
    LDPL_WARNING,
    LDPL_ERROR,
    LDPL_FATAL
};
typedef enum ld_plugin_status (*ld_plugin_claim_file_handler)(
    const struct ld_plugin_input_file *file, int *claimed);
typedef enum ld_plugin_status (*ld_plugin_claim_file_handler_v2)(
    const struct ld_plugin_input_file *file, int *claimed, int known_used);
typedef enum ld_plugin_status (*ld_plugin_all_symbols_read_handler)(void);
typedef enum ld_plugin_status (*ld_plugin_cleanup_handler)(void);
typedef enum ld_plugin_status (*ld_plugin_register_claim_file)(
    ld_plugin_claim_file_handler handler);
typedef enum ld_plugin_status (*ld_plugin_register_claim_file_v2)(
    ld_plugin_claim_file_handler_v2 handler);
typedef enum ld_plugin_status (*ld_plugin_register_all_symbols_read)(
    ld_plugin_all_symbols_read_handler handler);
typedef enum ld_plugin_status (*ld_plugin_register_cleanup)(
    ld_plugin_cleanup_handler handler);
typedef enum ld_plugin_status (*ld_plugin_add_symbols)(
    void *handle, int nsyms, const struct ld_plugin_symbol *syms);
typedef enum ld_plugin_status (*ld_plugin_get_input_file)(
    const void *handle, struct ld_plugin_input_file *file);
typedef enum ld_plugin_status (*ld_plugin_release_input_file)(const void *handle);
typedef enum ld_plugin_status (*ld_plugin_get_view)(
    const void *handle, const void **viewp);
typedef enum ld_plugin_status (*ld_plugin_get_symbols)(
    const void *handle, int nsyms, struct ld_plugin_symbol *syms);
typedef enum ld_plugin_status (*ld_plugin_add_input_file)(const char *pathname);
typedef enum ld_plugin_status (*ld_plugin_add_input_library)(const char *libname);
typedef enum ld_plugin_status (*ld_plugin_set_extra_library_path)(const char *path);
typedef enum ld_plugin_status (*ld_plugin_message)(int level, const char *format, ...);
typedef enum ld_plugin_status (*ld_plugin_get_input_section_count)(
    const void *handle, unsigned int *count);
typedef enum ld_plugin_status (*ld_plugin_get_input_section_type)(
    const struct ld_plugin_section section, unsigned int *type);
typedef enum ld_plugin_status (*ld_plugin_get_input_section_name)(
    const struct ld_plugin_section section, char **section_name_ptr);
typedef enum ld_plugin_status (*ld_plugin_get_input_section_contents)(
    const struct ld_plugin_section section,
    const unsigned char **section_contents, size_t *len);
typedef enum ld_plugin_status (*ld_plugin_update_section_order)(
    const struct ld_plugin_section *section_list, unsigned int num_sections);
typedef enum ld_plugin_status (*ld_plugin_allow_section_ordering)(void);
typedef enum ld_plugin_status (*ld_plugin_allow_unique_segment_for_sections)(void);
typedef enum ld_plugin_status (*ld_plugin_unique_segment_for_sections)(
    const char *segment_name, uint64_t segment_flags, uint64_t segment_alignment,
    const struct ld_plugin_section *section_list, unsigned int num_sections);
typedef enum ld_plugin_status (*ld_plugin_get_input_section_alignment)(
    const struct ld_plugin_section section, unsigned int *addralign);
typedef enum ld_plugin_status (*ld_plugin_get_input_section_size)(
    const struct ld_plugin_section section, uint64_t *secsize);
typedef enum ld_plugin_status (*ld_plugin_get_wrap_symbols)(
    uint64_t *num_symbols, const char ***wrap_symbol_list);

enum ld_plugin_tag {
    LDPT_NULL = 0,
    LDPT_API_VERSION,
    LDPT_GOLD_VERSION,
    LDPT_LINKER_OUTPUT,
    LDPT_OPTION,
    LDPT_REGISTER_CLAIM_FILE_HOOK,
    LDPT_REGISTER_ALL_SYMBOLS_READ_HOOK,
    LDPT_REGISTER_CLEANUP_HOOK,
    LDPT_ADD_SYMBOLS,
    LDPT_GET_SYMBOLS,
    LDPT_ADD_INPUT_FILE,
    LDPT_MESSAGE,
    LDPT_GET_INPUT_FILE,
    LDPT_RELEASE_INPUT_FILE,
    LDPT_ADD_INPUT_LIBRARY,
    LDPT_OUTPUT_NAME,
    LDPT_SET_EXTRA_LIBRARY_PATH,
    LDPT_GNU_LD_VERSION,
    LDPT_GET_VIEW,
    LDPT_GET_INPUT_SECTION_COUNT,
    LDPT_GET_INPUT_SECTION_TYPE,
    LDPT_GET_INPUT_SECTION_NAME,
    LDPT_GET_INPUT_SECTION_CONTENTS,
    LDPT_UPDATE_SECTION_ORDER,
    LDPT_ALLOW_SECTION_ORDERING,
    LDPT_GET_SYMBOLS_V2,
    LDPT_ALLOW_UNIQUE_SEGMENT_FOR_SECTIONS,
    LDPT_UNIQUE_SEGMENT_FOR_SECTIONS,
    LDPT_GET_SYMBOLS_V3,
    LDPT_GET_INPUT_SECTION_ALIGNMENT,
    LDPT_GET_INPUT_SECTION_SIZE,
    LDPT_REGISTER_NEW_INPUT_HOOK,
    LDPT_GET_WRAP_SYMBOLS,
    LDPT_ADD_SYMBOLS_V2,
    LDPT_GET_API_VERSION,
    LDPT_REGISTER_CLAIM_FILE_HOOK_V2
};

struct ld_plugin_tv {
    enum ld_plugin_tag tv_tag;
    union {
        int tv_val;
        const char *tv_string;
        ld_plugin_register_claim_file tv_register_claim_file;
        ld_plugin_register_claim_file_v2 tv_register_claim_file_v2;
        ld_plugin_register_all_symbols_read tv_register_all_symbols_read;
        ld_plugin_register_cleanup tv_register_cleanup;
        ld_plugin_add_symbols tv_add_symbols;
        ld_plugin_get_symbols tv_get_symbols;
        ld_plugin_add_input_file tv_add_input_file;
        ld_plugin_message tv_message;
        ld_plugin_get_input_file tv_get_input_file;
        ld_plugin_get_view tv_get_view;
        ld_plugin_release_input_file tv_release_input_file;
        ld_plugin_add_input_library tv_add_input_library;
        ld_plugin_set_extra_library_path tv_set_extra_library_path;
        ld_plugin_get_input_section_count tv_get_input_section_count;
        ld_plugin_get_input_section_type tv_get_input_section_type;
        ld_plugin_get_input_section_name tv_get_input_section_name;
        ld_plugin_get_input_section_contents tv_get_input_section_contents;
        ld_plugin_update_section_order tv_update_section_order;
        ld_plugin_allow_section_ordering tv_allow_section_ordering;
        ld_plugin_allow_unique_segment_for_sections tv_allow_unique_segment_for_sections;
        ld_plugin_unique_segment_for_sections tv_unique_segment_for_sections;
        ld_plugin_get_input_section_alignment tv_get_input_section_alignment;
        ld_plugin_get_input_section_size tv_get_input_section_size;
        ld_plugin_get_wrap_symbols tv_get_wrap_symbols;
    } tv_u;
};
typedef enum ld_plugin_status (*ld_plugin_onload)(struct ld_plugin_tv *tv);

typedef struct PlugSym {
    char *name;
    char *version;
    char *comdat_key;
    char def;
    char visibility;
    uint64_t size;
    int resolution;
} PlugSym;

typedef struct LtoModule {
    const char *path;
    uint8_t *data;
    size_t size;
    int fd;
    int active_fd;
    int claimed;
    PlugSym *syms;
    int nsyms;
    struct LtoModule *next;
} LtoModule;

typedef struct ResSym {
    const char *name;
    uint32_t hash;
    int reg_def;      /* 0 none, 1 weak/common, 2 strong */
    int reg_ref;
    int dso_def;
    int ir_def;       /* 0 none, 1 weak/common, 2 strong */
    int winner;       /* 0 unresolved, 1 regular, 2 IR, 3 DSO */
    LtoModule *prevail_mod;
    int prevail_kind; /* 1 weak, 2 strong */
    struct ResSym *next;
} ResSym;

static void *plugin_lib;
static char plugin_path_used[512];
static ld_plugin_claim_file_handler claim_handler;
static ld_plugin_all_symbols_read_handler all_symbols_handler;
static ld_plugin_cleanup_handler cleanup_handler;
static LtoModule *g_modules;
static int g_nmodules;
static char **g_outputs;
static size_t g_noutputs, g_capoutputs;
static int g_error;
static Link *g_link;

#define RES_BUCKETS 4096
static ResSym *g_res[RES_BUCKETS];
static ResSym *g_res_all;

static uint32_t res_hash(const char *s) {
    uint32_t h = 2166136261u;
    for (; *s; s++) {
        h ^= (uint8_t)*s;
        h *= 16777619u;
    }
    return h ? h : 1;
}

static ResSym *res_get(const char *name) {
    uint32_t h = res_hash(name);
    uint32_t slot = h & (RES_BUCKETS - 1);
    for (ResSym *r = g_res[slot]; r; r = r->next) {
        if (r->hash == h && strcmp(r->name, name) == 0) return r;
    }
    ResSym *r = calloc(1, sizeof(ResSym));
    if (!r) die("out of memory");
    r->name = strdup(name);
    r->hash = h;
    r->next = g_res[slot];
    g_res[slot] = r;
    r->prevail_kind = 0;
    r->prevail_mod = NULL;
    return r;
}

static void clear_res_table(void) {
    for (int i = 0; i < RES_BUCKETS; i++) g_res[i] = NULL;
    ResSym *r = g_res_all;
    while (r) {
        ResSym *nx = r->next;
        free((void *)r->name);
        free(r);
        r = nx;
    }
    g_res_all = NULL;
}

static LtoModule *module_for_handle(const void *handle) {
    for (LtoModule *m = g_modules; m; m = m->next)
        if ((void *)m == handle) return m;
    return NULL;
}

static int module_elf(LtoModule *m, const Elf64_Shdr **shdrs, unsigned int *nsh,
                      const char **shstr) {
    if (!m->data || m->size < sizeof(Elf64_Ehdr)) return 0;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)m->data;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0) return 0;
    if (eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_ident[EI_DATA] != ELFDATA2LSB)
        return 0;
    if (!eh->e_shoff || !eh->e_shnum) return 0;
    if (eh->e_shoff + (uint64_t)eh->e_shnum * sizeof(Elf64_Shdr) > m->size) return 0;
    *shdrs = (const Elf64_Shdr *)(m->data + eh->e_shoff);
    *nsh = eh->e_shnum;
    *shstr = eh->e_shstrndx < eh->e_shnum
                 ? (const char *)(m->data + (*shdrs)[eh->e_shstrndx].sh_offset)
                 : "";
    return 1;
}

static ld_plugin_claim_file_handler_v2 claim_handler_v2;

static enum ld_plugin_status h_register_claim(ld_plugin_claim_file_handler h) {
    claim_handler = h;
    return LDPS_OK;
}
static enum ld_plugin_status h_register_claim_v2(ld_plugin_claim_file_handler_v2 h) {
    claim_handler_v2 = h;
    return LDPS_OK;
}
static enum ld_plugin_status h_register_all_symbols(
    ld_plugin_all_symbols_read_handler h) {
    all_symbols_handler = h;
    return LDPS_OK;
}
static enum ld_plugin_status h_register_cleanup(ld_plugin_cleanup_handler h) {
    cleanup_handler = h;
    return LDPS_OK;
}

static enum ld_plugin_status h_add_symbols(
    void *handle, int nsyms, const struct ld_plugin_symbol *syms) {
    LtoModule *m = module_for_handle(handle);
    if (!m) return LDPS_BAD_HANDLE;
    m->nsyms = nsyms;
    m->syms = calloc((size_t)nsyms, sizeof(PlugSym));
    if (!m->syms) return LDPS_ERR;
    for (int i = 0; i < nsyms; i++) {
        m->syms[i].name = syms[i].name ? strdup(syms[i].name) : strdup("");
        m->syms[i].version = syms[i].version ? strdup(syms[i].version) : NULL;
        m->syms[i].comdat_key = syms[i].comdat_key ? strdup(syms[i].comdat_key) : NULL;
        m->syms[i].def = syms[i].def;
        m->syms[i].visibility = (char)syms[i].visibility;
        m->syms[i].size = syms[i].size;
        m->syms[i].resolution = LDPR_UNKNOWN;
    }
    return LDPS_OK;
}

static int sym_def_kind(char def) {
    if (def == LDPK_DEF) return 2;
    if (def == LDPK_WEAKDEF || def == LDPK_COMMON) return 1;
    return 0;
}

static enum ld_plugin_status h_get_symbols(
    const void *handle, int nsyms, struct ld_plugin_symbol *syms) {
    LtoModule *m = module_for_handle(handle);
    if (!m) return LDPS_BAD_HANDLE;
    for (int i = 0; i < nsyms; i++) {
        ResSym *r = res_get(syms[i].name ? syms[i].name : "");
        int kind = sym_def_kind(syms[i].def);
        int res;
        if (kind) {
            if (r->winner == 2 && r->prevail_mod == m) {
                if (r->reg_ref) res = LDPR_PREVAILING_DEF;
                else if ((g_link->opt.shared || g_link->opt.export_dynamic) &&
                         syms[i].visibility == LDPV_DEFAULT)
                    res = LDPR_PREVAILING_DEF_IRONLY_EXP;
                else
                    res = LDPR_PREVAILING_DEF_IRONLY;
            } else if (r->winner == 2) {
                res = LDPR_PREEMPTED_IR;
            } else {
                res = LDPR_PREEMPTED_REG;
            }
        } else {
            if (r->winner == 2) res = LDPR_RESOLVED_IR;
            else if (r->winner == 1) res = LDPR_RESOLVED_EXEC;
            else if (r->winner == 3) res = LDPR_RESOLVED_DYN;
            else res = LDPR_UNDEF;
        }
        syms[i].resolution = res;
        if (m->syms && i < m->nsyms) m->syms[i].resolution = res;
    }
    return LDPS_OK;
}

static enum ld_plugin_status h_get_view(const void *handle, const void **viewp) {
    LtoModule *m = module_for_handle(handle);
    if (!m) return LDPS_BAD_HANDLE;
    *viewp = m->data;
    return LDPS_OK;
}

static enum ld_plugin_status h_get_input_file(
    const void *handle, struct ld_plugin_input_file *file) {
    LtoModule *m = module_for_handle(handle);
    if (!m) return LDPS_BAD_HANDLE;
    if (m->active_fd >= 0) close(m->active_fd);
    m->active_fd = open(m->path, O_RDONLY | O_CLOEXEC);
    if (m->active_fd < 0) return LDPS_ERR;
    file->name = m->path;
    file->fd = m->active_fd;
    file->offset = 0;
    file->filesize = (off_t)m->size;
    file->handle = (void *)m;
    return LDPS_OK;
}

static enum ld_plugin_status h_release_input_file(const void *handle) {
    LtoModule *m = module_for_handle(handle);
    if (!m) return LDPS_BAD_HANDLE;
    if (m->active_fd >= 0) {
        close(m->active_fd);
        m->active_fd = -1;
    }
    return LDPS_OK;
}

static enum ld_plugin_status h_add_input_file(const char *pathname) {
    if (g_noutputs == g_capoutputs) {
        g_capoutputs = g_capoutputs ? g_capoutputs * 2 : 4;
        g_outputs = xrealloc(g_outputs, g_capoutputs * sizeof(char *));
    }
    g_outputs[g_noutputs++] = xstrdup(pathname);
    return LDPS_OK;
}

static enum ld_plugin_status h_message(int level, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    const char *tag = "lto";
    if (level == LDPL_WARNING) tag = "lto warning";
    else if (level >= LDPL_ERROR) tag = "lto error";
    fprintf(stderr, "tld: %s: ", tag);
    vfprintf(stderr, fmt, ap);
    if (!fmt[0] || fmt[strlen(fmt) - 1] != '\n') fputc('\n', stderr);
    va_end(ap);
    if (level >= LDPL_ERROR) g_error = 1;
    return LDPS_OK;
}

static enum ld_plugin_status h_section_count(
    const void *handle, unsigned int *count) {
    LtoModule *m = module_for_handle(handle);
    const Elf64_Shdr *sh;
    unsigned int n;
    const char *str;
    if (!m || !module_elf(m, &sh, &n, &str)) return LDPS_ERR;
    *count = n;
    return LDPS_OK;
}

static enum ld_plugin_status h_section_type(
    const struct ld_plugin_section sec, unsigned int *type) {
    LtoModule *m = module_for_handle(sec.handle);
    const Elf64_Shdr *sh;
    unsigned int n;
    const char *str;
    if (!m || !module_elf(m, &sh, &n, &str) || sec.shndx >= n) return LDPS_ERR;
    *type = (unsigned int)sh[sec.shndx].sh_type;
    return LDPS_OK;
}

static enum ld_plugin_status h_section_name(
    const struct ld_plugin_section sec, char **name) {
    LtoModule *m = module_for_handle(sec.handle);
    const Elf64_Shdr *sh;
    unsigned int n;
    const char *str;
    if (!m || !module_elf(m, &sh, &n, &str) || sec.shndx >= n) return LDPS_ERR;
    *name = strdup(str + sh[sec.shndx].sh_name);
    return *name ? LDPS_OK : LDPS_ERR;
}

static enum ld_plugin_status h_section_contents(
    const struct ld_plugin_section sec,
    const unsigned char **contents, size_t *len) {
    LtoModule *m = module_for_handle(sec.handle);
    const Elf64_Shdr *sh;
    unsigned int n;
    const char *str;
    if (!m || !module_elf(m, &sh, &n, &str) || sec.shndx >= n) return LDPS_ERR;
    *contents = m->data + sh[sec.shndx].sh_offset;
    *len = sh[sec.shndx].sh_size;
    return LDPS_OK;
}

static enum ld_plugin_status h_section_align(
    const struct ld_plugin_section sec, unsigned int *align) {
    LtoModule *m = module_for_handle(sec.handle);
    const Elf64_Shdr *sh;
    unsigned int n;
    const char *str;
    if (!m || !module_elf(m, &sh, &n, &str) || sec.shndx >= n) return LDPS_ERR;
    *align = (unsigned int)sh[sec.shndx].sh_addralign;
    return LDPS_OK;
}

static enum ld_plugin_status h_section_size(
    const struct ld_plugin_section sec, uint64_t *size) {
    LtoModule *m = module_for_handle(sec.handle);
    const Elf64_Shdr *sh;
    unsigned int n;
    const char *str;
    if (!m || !module_elf(m, &sh, &n, &str) || sec.shndx >= n) return LDPS_ERR;
    *size = sh[sec.shndx].sh_size;
    return LDPS_OK;
}

static enum ld_plugin_status h_ok(void) { return LDPS_OK; }
static enum ld_plugin_status h_update_order(
    const struct ld_plugin_section *list, unsigned int n) {
    (void)list;
    (void)n;
    return LDPS_OK;
}
static enum ld_plugin_status h_unique_segment(
    const char *name, uint64_t flags, uint64_t align,
    const struct ld_plugin_section *list, unsigned int n) {
    (void)name; (void)flags; (void)align; (void)list; (void)n;
    return LDPS_OK;
}

static int is_bitcode(const uint8_t *data, size_t size) {
    if (size >= 4 && data[0] == 'B' && data[1] == 'C' &&
        data[2] == 0xc0 && data[3] == 0xde)
        return 1;
    if (size >= 4 && data[0] == 0xde && data[1] == 0xc0 &&
        data[2] == 0x17 && data[3] == 0x0b)
        return 1;
    return 0;
}

static int elf_lto_format(const uint8_t *data, size_t size) {
    if (size < sizeof(Elf64_Ehdr) || memcmp(data, ELFMAG, SELFMAG) != 0)
        return 0;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)data;
    if (eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_ident[EI_DATA] != ELFDATA2LSB)
        return 0;
    if (eh->e_type != ET_REL || !eh->e_shoff || !eh->e_shnum) return 0;
    if (eh->e_shoff + (uint64_t)eh->e_shnum * sizeof(Elf64_Shdr) > size) return 0;
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(data + eh->e_shoff);
    const char *str = eh->e_shstrndx < eh->e_shnum
                          ? (const char *)(data + sh[eh->e_shstrndx].sh_offset)
                          : "";
    for (unsigned int i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_type == SHT_LLVM_LTO) return 1;
        if (sh[i].sh_name && str) {
            const char *nm = str + sh[i].sh_name;
            if (strcmp(nm, ".llvm.lto") == 0 || strcmp(nm, ".llvmbc") == 0)
                return 1;
        }
    }
    return 0;
}

static int elf_has_native_sections(const uint8_t *data, size_t size) {
    if (size < sizeof(Elf64_Ehdr) || memcmp(data, ELFMAG, SELFMAG) != 0)
        return 0;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)data;
    if (eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_ident[EI_DATA] != ELFDATA2LSB)
        return 0;
    if (eh->e_type != ET_REL || !eh->e_shoff || !eh->e_shnum) return 0;
    if (eh->e_shoff + (uint64_t)eh->e_shnum * sizeof(Elf64_Shdr) > size) return 0;
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(data + eh->e_shoff);
    for (unsigned int i = 0; i < eh->e_shnum; i++) {
        if ((sh[i].sh_flags & SHF_ALLOC) && !(sh[i].sh_flags & SHF_EXCLUDE) &&
            sh[i].sh_type != SHT_NULL && sh[i].sh_size > 0) {
            if (sh[i].sh_type == SHT_LLVM_LTO) continue;
            return 1;
        }
    }
    return 0;
}

int lto_is_lto_data(const uint8_t *data, size_t size) {
    return is_bitcode(data, size) || elf_lto_format(data, size);
}

static void scan_elf_symbols(const uint8_t *data, size_t size) {
    if (size < sizeof(Elf64_Ehdr) || memcmp(data, ELFMAG, SELFMAG) != 0)
        return;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)data;
    if (eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_ident[EI_DATA] != ELFDATA2LSB)
        return;
    if (!eh->e_shoff || !eh->e_shnum) return;
    if (eh->e_shoff + (uint64_t)eh->e_shnum * sizeof(Elf64_Shdr) > size) return;
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(data + eh->e_shoff);
    for (unsigned int i = 0; i < eh->e_shnum; i++) {
        uint32_t type = sh[i].sh_type;
        if (type != SHT_SYMTAB && type != SHT_DYNSYM) continue;
        if (sh[i].sh_offset + sh[i].sh_size > size) continue;
        if (sh[i].sh_link >= eh->e_shnum) continue;
        const Elf64_Shdr *strsh = &sh[sh[i].sh_link];
        if (strsh->sh_offset + strsh->sh_size > size) continue;
        const char *str = (const char *)(data + strsh->sh_offset);
        const Elf64_Sym *syms = (const Elf64_Sym *)(data + sh[i].sh_offset);
        size_t n = sh[i].sh_size / sizeof(Elf64_Sym);
        for (size_t j = 1; j < n; j++) {
            const Elf64_Sym *s = &syms[j];
            if (!s->st_name) continue;
            uint8_t bind = ELF64_ST_BIND(s->st_info);
            if (bind == STB_LOCAL) continue;
            const char *nm = str + s->st_name;
            if (!nm[0]) continue;
            ResSym *r = res_get(nm);
            if (type == SHT_SYMTAB) {
                if (s->st_shndx == SHN_UNDEF) {
                    r->reg_ref = 1;
                } else if (s->st_shndx == SHN_COMMON) {
                    if (r->reg_def < 1) r->reg_def = 1;
                } else {
                    int d = (bind == STB_WEAK) ? 1 : 2;
                    if (d > r->reg_def) r->reg_def = d;
                }
            } else {
                if (s->st_shndx != SHN_UNDEF) r->dso_def = 1;
            }
        }
    }
}

static char *find_plugin_path(Link *l) {
    if (l->opt.lto_plugin && l->opt.lto_plugin[0])
        return xstrdup(l->opt.lto_plugin);
    const char *env = getenv("TLD_LTO_PLUGIN");
    if (!env || !*env) env = getenv("MOLD_LTO_PLUGIN");
    if (env && *env) return xstrdup(env);
    static const char *pats[] = {
        "/usr/lib/LLVMgold.so",
        "/usr/lib64/LLVMgold.so",
        "/usr/lib/x86_64-linux-gnu/LLVMgold.so",
        "/usr/lib/bfd-plugins/LLVMgold.so",
        "/usr/lib/llvm*/lib/LLVMgold.so",
        "/usr/lib/llvm*/lib/liblto_plugin.so",
        "/usr/lib/bfd-plugins/liblto_plugin.so",
        "/usr/lib/gcc/*/*/liblto_plugin.so",
        "/usr/local/lib/LLVMgold.so",
        "/usr/local/lib/liblto_plugin.so",
        NULL
    };
    for (int i = 0; pats[i]; i++) {
        if (!strchr(pats[i], '*')) {
            if (access(pats[i], R_OK) == 0) return xstrdup(pats[i]);
            continue;
        }
        glob_t g;
        if (glob(pats[i], 0, NULL, &g) == 0 && g.gl_pathc > 0) {
            char *found = xstrdup(g.gl_pathv[g.gl_pathc - 1]);
            globfree(&g);
            return found;
        }
        globfree(&g);
    }
    return NULL;
}

static int load_plugin(Link *l) {
    char *path = find_plugin_path(l);
    if (!path) return 0;
    plugin_lib = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!plugin_lib) {
        warn("cannot load LTO plugin %s: %s", path, dlerror());
        free(path);
        return 0;
    }
    ld_plugin_onload onload = (ld_plugin_onload)dlsym(plugin_lib, "onload");
    if (!onload) {
        warn("LTO plugin %s has no onload entry point", path);
        dlclose(plugin_lib);
        plugin_lib = NULL;
        free(path);
        return 0;
    }
    snprintf(plugin_path_used, sizeof(plugin_path_used), "%s", path);
    static char outname[512];
    const char *base = strrchr(l->opt.output, '/');
    snprintf(outname, sizeof(outname), "%s", base ? base + 1 : l->opt.output);
    struct ld_plugin_tv tv[40];
    int n = 0;
#define TV(tag_, field_, val_) do { tv[n].tv_tag = (tag_); tv[n].tv_u.field_ = (val_); n++; } while (0)
    TV(LDPT_API_VERSION, tv_val, 1);
    TV(LDPT_GOLD_VERSION, tv_val, 1);
    TV(LDPT_LINKER_OUTPUT, tv_val,
       l->opt.shared ? LDPO_DYN : (l->opt.pie ? LDPO_PIE : LDPO_EXEC));
    TV(LDPT_OUTPUT_NAME, tv_string, outname);
    TV(LDPT_REGISTER_CLAIM_FILE_HOOK, tv_register_claim_file, h_register_claim);
    TV(LDPT_REGISTER_CLAIM_FILE_HOOK_V2, tv_register_claim_file_v2, h_register_claim_v2);
    TV(LDPT_REGISTER_ALL_SYMBOLS_READ_HOOK, tv_register_all_symbols_read,
       h_register_all_symbols);
    TV(LDPT_REGISTER_CLEANUP_HOOK, tv_register_cleanup, h_register_cleanup);
    TV(LDPT_ADD_SYMBOLS, tv_add_symbols, h_add_symbols);
    TV(LDPT_GET_SYMBOLS, tv_get_symbols, h_get_symbols);
    TV(LDPT_GET_SYMBOLS_V2, tv_get_symbols, h_get_symbols);
    TV(LDPT_GET_SYMBOLS_V3, tv_get_symbols, h_get_symbols);
    TV(LDPT_ADD_INPUT_FILE, tv_add_input_file, h_add_input_file);
    TV(LDPT_MESSAGE, tv_message, h_message);
    TV(LDPT_GET_INPUT_FILE, tv_get_input_file, h_get_input_file);
    TV(LDPT_RELEASE_INPUT_FILE, tv_release_input_file, h_release_input_file);
    TV(LDPT_GET_VIEW, tv_get_view, h_get_view);
    TV(LDPT_GET_INPUT_SECTION_COUNT, tv_get_input_section_count, h_section_count);
    TV(LDPT_GET_INPUT_SECTION_TYPE, tv_get_input_section_type, h_section_type);
    TV(LDPT_GET_INPUT_SECTION_NAME, tv_get_input_section_name, h_section_name);
    TV(LDPT_GET_INPUT_SECTION_CONTENTS, tv_get_input_section_contents, h_section_contents);
    TV(LDPT_GET_INPUT_SECTION_ALIGNMENT, tv_get_input_section_alignment, h_section_align);
    TV(LDPT_GET_INPUT_SECTION_SIZE, tv_get_input_section_size, h_section_size);
    TV(LDPT_UPDATE_SECTION_ORDER, tv_update_section_order, h_update_order);
    TV(LDPT_ALLOW_SECTION_ORDERING, tv_allow_section_ordering, h_ok);
    TV(LDPT_ALLOW_UNIQUE_SEGMENT_FOR_SECTIONS, tv_allow_unique_segment_for_sections, h_ok);
    TV(LDPT_UNIQUE_SEGMENT_FOR_SECTIONS, tv_unique_segment_for_sections, h_unique_segment);
    tv[n].tv_tag = LDPT_NULL;
    enum ld_plugin_status st = onload(tv);
    if (st != LDPS_OK || (!claim_handler && !claim_handler_v2)) {
        warn("LTO plugin %s failed to initialize", path);
        dlclose(plugin_lib);
        plugin_lib = NULL;
        free(path);
        return 0;
    }
    free(path);
    return 1;
#undef TV
}

void lto_process(Link *l, LtoItem *items, size_t nitems, char ***extra_paths,
                 size_t *nextra) {
    g_link = l;
    *extra_paths = NULL;
    *nextra = 0;
    int any = 0;
    for (size_t i = 0; i < nitems; i++) {
        items[i].is_lto = lto_is_lto_data(items[i].data, items[i].size);
        if (items[i].is_lto && l->opt.fat_lto_objects &&
            elf_has_native_sections(items[i].data, items[i].size))
            items[i].is_lto = 0;
        if (items[i].is_lto) any = 1;
    }
    if (!any) return;
    if (!load_plugin(l)) {
        for (size_t i = 0; i < nitems; i++) {
            if (!items[i].is_lto) continue;
            if (is_bitcode(items[i].data, items[i].size) ||
                !elf_has_native_sections(items[i].data, items[i].size)) {
                die("%s: LTO input requires the LLVM LTO plugin (LLVMgold.so / "
                    "liblto_plugin.so); pass -plugin PATH or set TLD_LTO_PLUGIN",
                    items[i].path);
            }
            items[i].is_lto = 0;
        }
        return;
    }

    int first_lto = -1;
    for (size_t i = 0; i < nitems; i++) {
        if (!items[i].is_lto) continue;
        LtoModule *m = calloc(1, sizeof(LtoModule));
        m->path = items[i].path;
        m->data = items[i].data;
        m->size = items[i].size;
        m->fd = open(m->path, O_RDONLY | O_CLOEXEC);
        m->active_fd = -1;
        if (m->fd < 0) die("cannot open %s: %s", m->path, strerror(errno));
        m->next = g_modules;
        g_modules = m;
        g_nmodules++;
        struct ld_plugin_input_file pf = {
            .name = m->path,
            .fd = m->fd,
            .offset = 0,
            .filesize = (off_t)m->size,
            .handle = m
        };
        int claimed = 0;
        enum ld_plugin_status st;
        if (claim_handler_v2) st = claim_handler_v2(&pf, &claimed, 0);
        else st = claim_handler(&pf, &claimed);
        if (st != LDPS_OK) die("%s: LTO plugin claim failed", m->path);
        m->claimed = claimed;
        if (claimed) {
            if (first_lto < 0) first_lto = (int)i;
            items[i].is_lto = 1;
        } else {
            items[i].is_lto = 0;
            if (is_bitcode(m->data, m->size) ||
                !elf_has_native_sections(m->data, m->size))
                die("%s: LTO plugin %s did not claim LTO input", m->path, plugin_path_used);
        }
    }

    for (size_t i = 0; i < nitems; i++) {
        if (items[i].is_lto) continue;
        scan_elf_symbols(items[i].data, items[i].size);
    }
    for (LtoModule *m = g_modules; m; m = m->next) {
        if (!m->claimed) continue;
        for (int i = 0; i < m->nsyms; i++) {
            ResSym *r = res_get(m->syms[i].name);
            int kind = sym_def_kind(m->syms[i].def);
            if (kind > r->ir_def) r->ir_def = kind;
        }
    }
    if (l->opt.entry) res_get(l->opt.entry)->reg_ref = 1;

    for (int b = 0; b < RES_BUCKETS; b++) {
        for (ResSym *r = g_res[b]; r; r = r->next) {
            if (r->reg_def == 2) {
                r->winner = 1;
            } else if (r->reg_def == 1) {
                if (r->ir_def == 2) r->winner = 2;
                else r->winner = 1;
            } else if (r->ir_def > 0) {
                r->winner = 2;
            } else if (r->dso_def) {
                r->winner = 3;
            } else {
                r->winner = 0;
            }
            if (r->winner == 2) {
                LtoModule *pick = NULL;
                int want = r->ir_def;
                for (LtoModule *m = g_modules; m && !pick; m = m->next) {
                    if (!m->claimed) continue;
                    for (int i = 0; i < m->nsyms; i++) {
                        if (strcmp(m->syms[i].name, r->name) != 0) continue;
                        int k = sym_def_kind(m->syms[i].def);
                        if (k && (want == 2 ? k == 2 : 1)) {
                            pick = m;
                            break;
                        }
                    }
                }
                r->prevail_mod = pick;
                if (!pick && r->reg_def == 1) {
                    r->winner = 1;
                }
            }
        }
    }

    if (!all_symbols_handler) die("LTO plugin did not register all-symbols-read");
    enum ld_plugin_status st = all_symbols_handler();
    if (st != LDPS_OK || g_error) die("LTO compilation failed");
    if (g_noutputs == 0) {
        warn("LTO plugin produced no output object");
    }

    for (size_t i = 0; i < nitems; i++) {
        if (!items[i].is_lto) continue;
        items[i].drop = 1;
        if ((int)i == first_lto && g_noutputs > 0) {
            items[i].drop = 0;
            items[i].replacement = g_outputs[0];
        }
    }
    if (g_noutputs > 1) {
        *nextra = g_noutputs - 1;
        *extra_paths = xmalloc(*nextra * sizeof(char *));
        for (size_t i = 1; i < g_noutputs; i++)
            (*extra_paths)[i - 1] = g_outputs[i];
    }
    clear_res_table();
}

void lto_cleanup(void) {
    if (cleanup_handler) {
        cleanup_handler();
        cleanup_handler = NULL;
    }
    LtoModule *m = g_modules;
    while (m) {
        LtoModule *nx = m->next;
        if (m->fd >= 0) close(m->fd);
        if (m->active_fd >= 0) close(m->active_fd);
        for (int i = 0; i < m->nsyms; i++) {
            free(m->syms[i].name);
            free(m->syms[i].version);
            free(m->syms[i].comdat_key);
        }
        free(m->syms);
        free(m);
        m = nx;
    }
    g_modules = NULL;
    g_nmodules = 0;
    for (size_t i = 0; i < g_noutputs; i++) free(g_outputs[i]);
    free(g_outputs);
    g_outputs = NULL;
    g_noutputs = g_capoutputs = 0;
}
