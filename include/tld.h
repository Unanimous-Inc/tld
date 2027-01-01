#ifndef TLD_H
#define TLD_H

#define _GNU_SOURCE
#include <elf.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <limits.h>
#include <setjmp.h>
#include <time.h>

#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#define ALIGN_UP(x, a) (((x) + ((a) - 1)) & ~((uint64_t)(a) - 1))
#define PAGE_SIZE 4096
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))

#define TLD_VERSION "0.1.0"

/* ---------- driver integration (src/driver.c) ---------- */
int tld_driver_try(int argc, char **argv, int *status);

/* ---------- util ---------- */
extern __thread jmp_buf *tld_die_jmp;
extern __thread char tld_die_msg[512];
void die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
void warn(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
extern int tld_color_diagnostics; /* -1 auto, 0 never, 1 always */
extern int tld_fatal_warnings;
extern int tld_no_warnings;
int tld_warnings_enabled(void);
char *tld_demangle(const char *name);
void *xmalloc(size_t n);
void *huge_alloc(size_t n);
void input_release_old_maps(void);
void *thread_alloc(size_t n);
void *xcalloc(size_t n, size_t sz);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);
char *xstrndup(const char *s, size_t n);
typedef struct ArenaMark {
    void *chunk;
    size_t used;
} ArenaMark;
void *arena_alloc(size_t n);
void *arena_calloc(size_t n, size_t sz);
char *arena_strdup(const char *s);
char *arena_strndup(const char *s, size_t n);
ArenaMark arena_mark(void);
void arena_reset(ArenaMark m);

typedef struct {
    uint8_t *p;
    size_t len;
    size_t cap;
} Buf;

void buf_reserve(Buf *b, size_t extra);
void buf_append(Buf *b, const void *p, size_t n);
void buf_append_str(Buf *b, const char *s);
void buf_append_u8(Buf *b, uint8_t v);
void buf_append_u32(Buf *b, uint32_t v);
void buf_append_u64(Buf *b, uint64_t v);
size_t buf_align(Buf *b, size_t align);
void buf_zero(Buf *b, size_t n);
void buf_put(Buf *b, size_t off, const void *p, size_t n);
void buf_set_u32(Buf *b, size_t off, uint32_t v);
void buf_set_u64(Buf *b, size_t off, uint64_t v);

uint64_t hash_bytes(const char *s, size_t len);
void sym_prefetch_hash(uint64_t h);
uint64_t hash_u64(uint64_t x);

typedef struct {
    uint32_t hash;
    uint32_t off;
    uint32_t len;
} StrInternEnt;

typedef struct {
    Buf buf;
    StrInternEnt *ents;
    size_t cap;
    size_t n;
} StrIntern;

void str_intern_init(StrIntern *si);
uint32_t str_intern_add(StrIntern *si, const char *s, size_t len);
uint32_t str_intern_add_hashed(StrIntern *si, const char *s, size_t len, uint32_t h);

/* ---------- options ---------- */
typedef struct {
    const char *output;
    const char *dynamic_linker;
    const char *entry;
    const char *soname;
    int shared;
    int pie;
    int nostdlib;
    int static_link;
    int build_id;
    int build_id_style;
    const uint8_t *build_id_hex;
    size_t build_id_hex_len;
    int hash_gnu;
    int hash_sysv;
    int export_dynamic;
    int relro;
    int trace;
    int print_map;
    const char *map_file;
    const char *dependency_file;
    int oformat_binary;
    int stats;
    int relocatable;
    int static_pie;
    int pack_dyn_relocs;
    int emit_relocs;
    int zero_to_bss;
    int no_dynamic_linker;
    int emit_symtab;
    int strip_debug;
    int discard_all;
    int discard_locals;
    int discard_none;
    int strip_discarded;
    int dynamic_list_data;
    int gc_sections;
    int gc_keep_exported;
    int print_gc_sections;
    const char *gc_file;
    int icf;          /* 0=none, 1=safe, 2=all */
    int ignore_data_address_equality;
    int now;          /* DT_FLAGS_1 NOW */
    int relax;        /* --relax / --no-relax (default on) */
    int rwx_warn;     /* --warn-rwx-segments (default on) */
    int rwx_error;    /* --error-rwx-segments */
    int execstack;    /* 0=noexecstack (default), 1=execstack, 2=if-needed */
    int text_mode;    /* 0=notext (allow), 1=-z text (error on DT_TEXTREL) */
    int warn_textrel; /* 0=off, 1=warn any output, 2=warn shared only */
    int allow_multiple_defs;
    int undefined_ok; /* -z undefs / --unresolved-symbols=ignore-all */
    int as_needed;    /* default for libraries */
    int verbose;
    const char *lto_plugin;
    const char *version_script;
    const char *init_sym;
    const char *fini_sym;
    char **filters;
    size_t nfilters;
    char **auxiliaries;
    size_t nauxiliaries;
    char *audit;
    char *depaudit;
    char *rpath;
    int enable_new_dtags;
    int nocopyreloc;
    int rodynamic;
    int start_stop_protected;
    int rewrite_endbr;
    int symbolic_kind;    /* 0=none 1=all 2=functions 3=non-weak 4=non-weak-functions */
    int apply_dynamic_relocs;
    int execute_only;
    unsigned flags1_extra;
    int z_nodefaultlib;
    int z_origin;
    const char *chroot_dir;
    const char *sysroot;
    char **trace_syms;
    size_t ntrace_syms;
    int thread_count;
    int fork;
    int noinhibit_exec;
    int demangle;
    int quick_exit;
    int print_icf_sections;
    const char *icf_file;
    int fat_lto_objects;
    int had_errors;
    int fatal_warnings;
    int no_warnings;
    int warn_common;
    int has_color;
    int color;
    int undefined_version;
    int machine;      /* ELF e_machine target (0 = detect from inputs) */
    int eh_frame_hdr; /* emit .eh_frame_hdr */
    int compress_debug; /* 0 none, 1 zlib, 2 zstd */
    int compress_level;
    int separate_debug_file;
    const char *debug_file;
    int gdb_index;
    int compact_debug;
    int detach;
    int sectionheader;          /* emit a section header table */
    int keep_text_section_prefix;
    char **libdirs;
    size_t nlibdirs;
    int nmagic;
    int omagic;
    int noseparate_code;
    int mmap_output_mode; /* 0=auto, 1=force mmap, 2=force write */
    int image_base_set;
    uint64_t image_base;
    size_t spare_dynamic_tags;
    size_t spare_program_headers;
    uint64_t max_page_size;
    uint64_t common_page_size;
    uint64_t stack_size;
    const char *package_metadata;
    int repro;

    int shuffle_sections;
    uint64_t shuffle_seed;
    int reverse_sections;
    int sort_section;           /* 0=none, 1=name, 2=alignment */
    int sort_common;
} Options;

/* ---------- input model ---------- */
typedef struct Symbol Symbol;
typedef struct InputFile InputFile;
typedef struct VersionNode VersionNode;

typedef enum {
    OS_INTERP = 0,
    OS_NOTE_BUILDID,
    OS_NOTE_PACKAGE,
    OS_NOTE_PROPERTY,
    OS_HASH,
    OS_GNU_HASH,
    OS_DYNSYM,
    OS_DYNSTR,
    OS_GNU_VERSION,
    OS_GNU_VERSION_D,
    OS_GNU_VERSION_R,
    OS_RELA_DYN,
    OS_RELA_PLT,
    OS_RELR,
    OS_INIT,
    OS_PLT,
    OS_TEXT,
    OS_FINI,
    OS_RODATA,
    OS_EH_FRAME_HDR,
    OS_EH_FRAME,
    OS_DATA_REL_RO,
    OS_PREINIT_ARRAY,
    OS_INIT_ARRAY,
    OS_FINI_ARRAY,
    OS_TDATA,
    OS_TBSS,
    OS_DYNAMIC,
    OS_GOT,
    OS_GOT_PLT,
    OS_DATA,
    OS_BSS,
    OS_RWX,
    OS_COMMENT,
    OS_SYMTAB,
    OS_STRTAB,
    OS_SHSTRTAB,
    OS_COUNT
} OutSecId;

#define OS_MAX_OUTSEC 256

typedef struct MergeInfo {
    uint64_t *map;        /* SHF_MERGE entry -> carrier offset */
    uint64_t *orig;       /* SHF_STRINGS: entry start offsets, sorted */
    struct InputSection *carrier;
    uint64_t n;
    uint32_t entsize;
} MergeInfo;

typedef struct InputSection {
    const char *name;
    uint64_t flags;
    uint64_t size;        /* bytes present in file */
    const uint8_t *data;
    InputFile *file;
    uint64_t out_off;     /* offset within output section */
    uint64_t align;
    uint64_t copy_size;   /* bytes to copy (eh_frame trims terminator) */
    struct InputSection *folded_into;
    MergeInfo *merge;
    uint64_t entsize;
    uint32_t *reloc_sec;  /* matching SHT_RELA section index, -1 if none */
    uint32_t type;
    int32_t outsec;       /* OutSecId or -1 */
    uint32_t discarded : 1;
    uint32_t gc_live : 1;
    uint32_t address_taken : 1; /* ICF safe-mode address significance */
    uint32_t folded : 1;  /* removed by ICF, address aliases folded_into */
    uint32_t : 28;
    int index;
    int relsec;           /* matching SHT_RELA section index, -1 if none */
    int icf_idx;          /* index in ICF worklist, -1 if not eligible */
    int reloc_count;
} InputSection;

typedef struct InputRela {
    const Elf64_Rela *rels;
    InputSection *target;
    uint64_t n;
} InputRela;

typedef struct RelaWork {
    InputFile *f;
    const InputRela *rel;
} RelaWork;
/* One COMDAT group entry, precomputed in parse_elf_file (parallel parse). */
typedef struct ComdatGroup {
    uint64_t hash;
    const char *name;
    const uint8_t *members; /* group section bytes after the flag word */
    uint32_t nmembers;
} ComdatGroup;

struct InputFile {
    char *path;
    char *map_path;       /* backing file path when data is a private file map */
    int be;               /* input is big-endian */
    uint8_t *data;
    size_t size;
    int is_obj;
    int is_dso;
    int is_archive_member;
    int data_mmap;        /* data is a private file mapping owned by this file */
    int map_shared;       /* the mapping is also used by another input */
    uint64_t map_dev;     /* identity of the file the mapping came from */
    uint64_t map_ino;
    int64_t map_mtime_ns;
    int loaded;           /* ordered into link */
    int comdat_done;
    int has_local_ifunc;  /* an STT_GNU_IFUNC symbol with local binding */
    ComdatGroup *comdat_groups;
    int ncomdat_groups;
    Elf64_Ehdr *ehdr;
    Elf64_Shdr *shdrs;
    const char *shstr;
    InputSection *isecs;
    int nisec;
    InputRela *relas;     /* SHT_RELA sections and targets, in section order */
    int nrela;
    Elf64_Sym *syms;
    size_t nsyms;
    uint32_t *gc_target;  /* per-symbol target section id during gc_sections */
    uint64_t *gc_deferred; /* per-symbol unresolved_deferred bits during gc_sections */
    const uint32_t *sym_xshndx;
    size_t sym_nxshndx;
    size_t nglobal_entries;
    const char *strtab;
    size_t strtab_size;
    Symbol **symmap;      /* per-symtab global symbol */
    uint64_t *sym_hashes; /* per-symtab name hash, filled at parse */
    uint32_t *sym_lens;   /* per-symtab name length */
    uint64_t *apply_syms; /* reloc apply table: 3 targets per symtab index */
    int *local_got;       /* per-symtab index, -1 unset */
    int *local_plt;
    Symbol **local_ifunc; /* per-symtab index, lazily created IFUNC symbols */
    /* dynamic (DSO) symbols */
    Elf64_Sym *dynsyms;
    size_t ndynsyms;
    const uint8_t *gnu_hash;
    size_t gnu_hash_size;
    const uint32_t *sysv_hash;
    size_t sysv_hash_size;
    const char *dynstr;
    size_t dynstr_size;
    const uint16_t *versym;
    size_t nversym;
    const uint8_t *verdef;
    size_t verdef_size;
    const char *soname;
    int needed;
    int as_needed;
    int needed_live;
    int lib_idx;
    const char *archive_path;
    InputFile *next;
    uint32_t sym_rank;
    int ord;
};

typedef struct ArchiveMember {
    const char *name;
    uint8_t *data;
    size_t size;
    uint64_t hdr_off;
    int pulled;
    int mapped;
    int parsed;             /* member ELF resolution attempted */
    InputFile *file;        /* parsed member, cached after first touch */
    char *parse_err;        /* deferred diagnostic from a speculative parse */
    uint64_t map_dev;       /* identity of the file thin_read_member mapped */
    uint64_t map_ino;
    int64_t map_mtime_ns;
    int map_stat_ok;
} ArchiveMember;

typedef struct Archive {
    char *path;
    uint8_t *data;
    size_t size;
    ArchiveMember *members;
    int nmembers;
    int whole;
    const char **sym_names;
    uint64_t *sym_offs;
    size_t nsyms;
    int thin;
    int out_checked;        /* backing file compared with the output once */
    int out_is_output;
    int *sym_member;        /* index entry -> member index, built once */
    uint64_t *sym_hashes;   /* cached name hash per index entry */
    uint32_t *sym_lens;     /* cached name length per index entry */
    uint64_t last_scan_epoch;
    int scanned;
    struct Archive *next;
} Archive;

typedef struct SymVer {
    const char *base;      /* base name for .symver dynamics */
    const char *dso_name;  /* version required from the providing DSO */
    uint32_t hash;
    uint16_t idx;          /* output .gnu.version index for a needed version */
} SymVer;

struct Symbol {
    const char *name;
    uint64_t final_addr;
    uint64_t value;       /* st_value within section, or abs value, or common size */
    uint64_t sym_size;
    union {
        InputFile *file;
        InputFile *dso;
    };
    InputSection *isec;
    SymVer *ver;          /* version names/indices, NULL for plain symbols */
    /* canon_min is only needed while symbols are sorted at finalize;
       common_off is assigned to commons/copies afterwards. */
    union {
        uint64_t canon_min;
        uint64_t common_off;  /* offset inside .bss */
    };
    /* state 3 (common) and state 2/4 (DSO import/copy) are mutually exclusive */
    union {
        uint64_t common_size;
        uint64_t dso_size;
    };
    /* common alignment, DSO value and IFUNC resolver are state-disjoint */
    union {
        uint64_t common_align;
        uint64_t dso_value;
        uint64_t resolver_addr;
    };
    int32_t plt_idx;
    int32_t got_idx;
    uint32_t hash;
    uint32_t name_len;
    uint32_t visibility : 2;
    uint32_t is_import : 1;
    uint32_t is_exported : 1;
    uint32_t preemptible : 1;  /* shared-lib export that can be interposed */
    uint32_t start_stop : 2;   /* 0=none 1=__start_ 2=__stop_ */
    uint32_t ver_hidden : 1;   /* VERSYM_HIDDEN (non-default .symver) */
    uint32_t ver_local : 1;    /* excluded by version script local pattern */
    uint32_t unresolved_deferred : 1;
    uint32_t unresolved_live : 1;
    uint32_t is_abs : 1;
    uint32_t dso_ver_hidden : 1; /* non-default version from the providing DSO */
    uint32_t list_mark : 1;      /* seen while building the canonical symbol list */
    uint32_t ver_idx : 16;     /* version definition index, 0 if none */
    /* fields read concurrently by prescan tasks stay in separate bytes */
    uint8_t binding;
    uint8_t type;
    uint8_t state;
    uint8_t is_copy;
    uint8_t is_dynamic;
    uint8_t needs_plt;
    uint8_t needs_copy;
    uint8_t sym_lock;
    int32_t dynsym_idx;
    uint32_t dynstr_off;
    uint32_t symtab_off;
    int32_t out_sym_idx;       /* 1-based index in the output .symtab, 0 if none */
    int32_t final_sec;         /* output section id */
};

SymVer *sym_ver_get(Symbol *s);

typedef struct DynReloc {
    uint32_t type;
    uint32_t sym_idx;     /* dynsym index, or 0 */
    /* target: input section offset, got slot, or bss copy */
    InputSection *isec;
    uint64_t off;
    int got_kind;         /* 0=none, 1=.got slot, 2=.got.plt slot, 3=.bss copy */
    uint64_t got_off;
    Symbol *sym;
    int is_local;
    InputSection *local_isec;
    uint64_t local_value;
    uint64_t addend;      /* relocation addend A */
    uint64_t target_addr;
    uint64_t final_addend;
    int is_rela_plt;
} DynReloc;

typedef struct OutSection {
    const char *name;
    uint32_t type;
    uint64_t flags;
    uint64_t align;
    uint64_t entsize;
    uint64_t size;
    uint64_t offset;
    uint64_t vaddr;
    int is_input;
    int present;
    int detached;
    int shndx;
    uint32_t name_off;
    uint32_t sh_link;
    uint32_t sh_info;
    Buf gen;
    InputSection **ins;
    size_t nins;
    size_t capins;
    uint64_t copy_total;
} OutSection;

typedef struct EmitRelSec {
    int outsec;           /* target OutSecId */
    const char *name;     /* ".rela.text" etc. */
    uint64_t size;
    uint64_t offset;
    int shndx;
    uint32_t name_off;
    Buf gen;
    size_t written;
} EmitRelSec;

typedef struct Script Script;

typedef struct {
    const char *name;
    uint32_t name_len;
    uint32_t symtab_off;
    InputFile *file;
    InputSection *isec;
    uint64_t value;
    uint64_t size;
    uint8_t type;
    uint8_t other;
    int is_abs;
} LocalSymOut;
typedef struct DefsymAlias {
    Symbol *sym;
    char *target;
    int64_t addend;
} DefsymAlias;

typedef struct LocalGotRef {
    InputFile *f;
    uint32_t symidx;
    uint32_t slot;
} LocalGotRef;

typedef struct Link {
    Options opt;
    uint64_t sec_start[OS_COUNT];
    InputFile *files;
    InputFile **ordered;
    size_t nordered;
    size_t capordered;
    RelaWork *rela_work;
    size_t nrela_work;
    Archive *archives;
    OutSection *os;
    int nos;
    int os_cap;

    Symbol **sym_buckets;
    size_t sym_buckets_size;
    size_t nglobal_syms;
    size_t sym_epoch;
    Symbol **sym_all;
    size_t nsym_all;
    Symbol **xifuncs;
    size_t nxifuncs;
    size_t cap_xifuncs;

    DynReloc *dynrels;
    size_t ndynrels;
    size_t cap_dynrels;
    size_t n_dynrels_emitted;
    DynReloc *pltrels;
    size_t npltrels;
    size_t cap_pltrels;

    InputFile **dsos;
    size_t ndsos;
    char **needed;
    size_t nneeded;

    size_t ngot;
    size_t nplt;

    Symbol **out_syms;
    size_t nout_syms;
    size_t cap_out_syms;
    LocalSymOut *local_out_syms;
    size_t nlocal_out_syms;
    size_t cap_local_out_syms;
    char **retain_syms;
    size_t nretain_syms;
    char **exclude_libs;
    size_t nexclude_libs;
    char **unique_patterns;
    size_t nunique_patterns;
    LocalGotRef *local_got_refs;
    size_t nlocal_got_refs;
    size_t cap_local_got_refs;
    Symbol **dynsyms;
    size_t ndynsyms;
    size_t cap_dynsyms;
    uint64_t *needed_off;
    uint64_t bss_used;

    char **repro_inputs;
    size_t nrepro_inputs;
    char **repro_argv;
    int repro_argc;

    int has_dynamic;
    int output_type;      /* ET_EXEC or ET_DYN */
    uint64_t base_addr;
    uint64_t entry_addr;
    uint64_t ehdr_size;
    uint64_t phdr_size;
    int nphdr;

    /* layout */
    uint64_t seg_off[4];
    uint64_t seg_vaddr[4];
    uint64_t seg_filesz[4];
    uint64_t seg_memsz[4];
    uint64_t seg_flags[4];
    int nsegs;

    uint64_t file_size;
    uint64_t shoff;
    uint64_t shnum;
    uint8_t *outbuf;
    size_t outbuf_size;
    int out_fd;
    int outbuf_mapped;
    uint8_t build_id_precomputed[20];
    int tls_window_cross;
    int build_id_precomputed_ok;
    int build_tail_done;
    int headers_written;

    /* dynamic */
    uint64_t dynsym_count;
    uint64_t hash_nbucket;
    uint64_t gnu_nbucket;
    uint64_t gnu_maskwords;
    uint64_t gnu_shift2;
    char **export_patterns;
    size_t nexport_patterns;
    uint32_t soname_off;
    uint32_t rpath_off;
    uint32_t audit_off;
    uint32_t depaudit_off;
    uint32_t *filter_offs;
    uint32_t *aux_offs;
    char **require_defined;
    size_t nrequire_defined;
    char **undefined_syms;
    size_t nundefined_syms;
    char **wrap_syms;
    size_t nwrap_syms;
    char **wrap_names;
    char **defsym_args;
    size_t ndefsym_args;
    struct DefsymAlias *defsym_aliases;
    size_t ndefsym_aliases;
    int gnu_hash;
    uint64_t eh_frame_hdr_addr;
    uint64_t got_addr;
    uint64_t gotplt_addr;
    uint64_t plt_addr;
    uint64_t dynamic_addr;
    uint64_t dynstr_addr;
    uint64_t dynsym_addr;
    uint64_t hash_addr;

    VersionNode *ver_nodes;
    int nver_nodes;
    int verdef_count;
    int verneed_count;
    int ver_parsed;
    uint32_t ver_base_off;
    char *ver_base_name;
    struct Script *script;
    int common_total_off;
    size_t gc_removed_sections;
    uint64_t gc_removed_bytes;
    size_t ntextrel;
    char *textrel_sec;
    Symbol **common_syms;
    size_t ncommon;

    int debuglink_id;
    int gdb_index_id;

    char **dep_files;
    size_t ndep_files;
    size_t cap_dep_files;

    int os_secsym[OS_COUNT]; /* output symtab index of each output section symbol */
    int nsymtab_secsyms;
    int symtab_first_global;
    struct EmitRelSec *erels;
    size_t nerels;
    int exited;
    int machine;      /* ELF e_machine of this link */
    int be;           /* big-endian output (elf64ppc) */
    int be_set;       /* endianness chosen by -m */
} Link;

extern Link *L;
extern OutSection *OS;

/* pool.c: worker pool contract.  pool_resolve_threads(0) sizes the pool to
   the logical CPUs available to the process, capped at 64 participants (caller
   plus helpers); pool_init takes the helper count.  pool_init(0) (--no-threads)
   runs every task inline on the calling thread; pool_parallel() runs
   fn(arg, idx) for each idx in [0, n) on the pool and returns after all
   tasks finished, so results must be written to per-index storage.  pool_parallel_ordered()
   runs every fn(arg, idx) for idx in [0, n) first (on the pool when workers
   exist, inline otherwise) and only then commit(arg, idx) for idx = 0..n-1
   in ascending order on the calling thread.  fn must not depend on commit's
   mutations because commit always runs after all tasks; order-sensitive
   shared state (append lists, slot allocation, first-error reporting)
   belongs in commit, and commit may read any task's per-index result.  The
   observable order and results are identical for every thread count and
   schedule. */
int pool_cpu_threads(void);
int pool_cpu_cores(void);
int pool_resolve_threads(int requested);
int pool_resolve_threads_for(int requested, int threads, int cores);
void pool_init(int nworkers);
void pool_shutdown(void);
void pool_parallel(void (*fn)(void *arg, size_t idx), void *arg, size_t n);
void pool_parallel_ordered(void (*fn)(void *arg, size_t idx),
                           void (*commit)(void *arg, size_t idx),
                           void *arg, size_t n);
int pool_workers(void);

/* input.c */
InputFile *input_load_file(const char *path);
InputFile *input_map_file(const char *path);
InputFile *input_load_member(const uint8_t *data, size_t size, const char *name);
uint32_t input_sym_shndx(const InputFile *f, const Elf64_Sym *es);
Archive *archive_load(const char *path);
Archive *archive_load_data(const char *path, uint8_t *data, size_t size, int whole);
void input_add_ordered(InputFile *f);
void archive_probe(Archive *ar);
void archive_pull(Archive *ar, Link *l);
int parse_elf_file(InputFile *f);
int outsec_for_input(const char *name, uint64_t flags, uint32_t type);
void comdat_reset(void);

/* symbols.c */
void sym_init(Link *l);
void sym_stats_finish(void);
void sym_stats_disable(void);
void sym_reset(void);
void sym_reserve(Link *l, size_t total_syms, size_t global_entries);
void sym_assign_batch(InputFile **batch, size_t n);
void sym_serial_begin(void);
Symbol *sym_get(const char *name);
Symbol *sym_get_len(const char *name, size_t len);
Symbol *sym_find(const char *name);
Symbol *sym_find_hashed(const char *name, size_t len, uint64_t hash);
int sym_lib_excluded(Link *l, Symbol *s);
void sym_ensure_dynsym(Link *l, Symbol *s);
Symbol *sym_insert(InputFile *f, Elf64_Sym *sym);
void sym_register_object(InputFile *f);
void sym_finalize(Link *l);
void sym_check_undefined(Link *l);
void sym_finalize_addrs(Link *l);
void bss_alloc_reserved(Link *l, uint64_t size, uint64_t align, uint64_t *off_out);
void sym_apply_archive_symbols(InputFile *f, int pull);
void sym_mark_undef(InputFile *f, uint32_t idx);
Symbol *sym_lookup_dso(const char *name, size_t len);
int sym_archive_member_needed(InputFile *mf);
void comdat_dedup(Link *l);

/* icf.c */
void icf_fold(Link *l);

/* layout.c */
void outsec_init(Link *l);
int outsec_add(Link *l, const char *name, uint32_t type, uint64_t flags,
               uint64_t align, uint64_t entsize);
void extra_sections_prepare(Link *l);
void layout_nonalloc_tail(Link *l);
void debug_finalize(Link *l);
void reloc_apply_debug(Link *l, InputFile *f, InputSection *is, uint8_t *buf, size_t bufsize);
void layout_size_inputs(Link *l);
void repro_write(Link *l);
void layout_sections(Link *l);
void rwx_segment_check(Link *l);
void copy_input_sections(Link *l);
typedef struct CopyTask {
    int sec_id;
    size_t start;
    size_t end;
    int gen;
    size_t dst_off;
    const uint8_t *src;
    size_t len;
} CopyTask;

void copy_task_exec(Link *l, const CopyTask *t);
void layout_open_outbuf(Link *l);
void build_outbuf(Link *l);
void build_outbuf_and_reloc(Link *l);
void flush_outbuf(Link *l);

/* version.c */
void version_parse_script(Link *l, const char *path);
void version_apply(Link *l);
void version_prepare(Link *l, Buf *dynstr);
const char *sym_dyn_name(const Symbol *s);

/* emit-relocs helpers (dynamic.c) */
void emit_relocs_prepare(Link *l);
void emit_relocs_finalize(Link *l);

/* dynamic.c */
void relr_build(Link *l);
void dyn_prepare(Link *l);
void symtab_prepare(Link *l);
void build_id_prepare(Link *l);
void package_metadata_prepare(Link *l);
void build_id_finalize(Link *l);
#define BUILD_ID_TREE_PARTS 32
int build_id_tree_hash_applies(const Link *l);
void build_id_tree_part(const uint8_t *p, size_t len, uint8_t out[20]);
void build_id_tree_combine(const uint8_t parts[BUILD_ID_TREE_PARTS][20], uint8_t out[20]);
void symtab_finalize(Link *l);
void dyn_finalize(Link *l);
void dyn_emit_sizes(Link *l);
typedef struct {
    uint64_t off;
    uint64_t val;
} DynWrite;
size_t dyn_reloc_writes(Link *l, DynWrite **out);
void dyn_apply_relocs(Link *l);
void rewrite_endbr(Link *l);

/* gc.c */
void gc_sections(Link *l);

/* ehframe.c */
void eh_frame_prepare(Link *l);
void eh_frame_finalize(Link *l);

/* reloc.c */
void zero_to_bss_sections(Link *l);
void reloc_prescan(Link *l);
void reloc_apply(Link *l);
int reloc_fused_pass(Link *l, CopyTask *tasks, size_t ntasks);
void textrel_check(Link *l);
uint64_t sym_addr(Symbol *s);

/* lto.c */
typedef struct {
    const char *path;
    uint8_t *data;
    size_t size;
    int is_lto;
    int drop;
    char *replacement;
} LtoItem;

int lto_is_lto_data(const uint8_t *data, size_t size);
void lto_process(Link *l, LtoItem *items, size_t nitems, char ***extra_paths,
                 size_t *nextra);
void lto_cleanup(void);

/* thin.c */
int archive_magic(const uint8_t *data, size_t size);
int thin_read_member(const char *archive_path, const char *name, uint8_t **data, size_t *size,
                     uint64_t *dev, uint64_t *ino, int64_t *mtime_ns);
char *thin_member_path(const char *archive_path, const char *name);
int archive_member_map(Archive *ar, ArchiveMember *m);

/* binary.c */
void layout_binary(Link *l);

/* depfile.c */
void dep_add_file(Link *l, const char *path);
void write_dependency_file(Link *l);

/* elf32_targets.c */
int elf32_target_requested(int argc, char **argv);
int elf32_target_main(int argc, char **argv);

/* aarch64.c */
void aarch64_prescan(Link *l);
void aarch64_apply(Link *l);
void aarch64_dyn_prepare(Link *l);
void aarch64_finalize_plt(Link *l);
uint64_t aarch64_plt_entry_addr(Link *l, int plt_idx);

/* s390x.c */
void s390x_prescan(Link *l);
void s390x_apply(Link *l);
uint64_t s390x_plt_entry_addr(Link *l, int plt_idx);
void s390x_dyn_prepare(Link *l);
void s390x_finalize_plt(Link *l);
void s390x_bswap_image(Link *l);
/* loongarch.c */
void loongarch_prescan(Link *l);
void loongarch_apply(Link *l);
void loongarch_dyn_prepare(Link *l);
void loongarch_finalize_plt(Link *l);
uint64_t loongarch_plt_entry_addr(Link *l, int plt_idx);
uint32_t loongarch_relative_type(void);

/* riscv32.c */
int riscv32_target_requested(int argc, char **argv);
int riscv32_main(int argc, char **argv);

/* riscv.c */
void riscv_prescan(Link *l);
void riscv_apply(Link *l);
void riscv_dyn_prepare(Link *l);
void riscv_finalize_plt(Link *l);
uint64_t riscv_plt_entry_addr(Link *l, int plt_idx);
/* ppc64.c */
void ppc64_prescan(Link *l);
void ppc64_apply(Link *l);
void ppc64_dyn_prepare(Link *l);
void ppc64_finalize_plt(Link *l);
uint64_t ppc64_plt_entry_addr(Link *l, int plt_idx);
void ppc64_endian_fixup(Link *l);
void ppc64_normalize_be(InputFile *f);
void elf64_be_endian_fixup(Link *l);
void elf64_be_normalize(InputFile *f);
/* sparc64.c */
void sparc64_prescan(Link *l);
void sparc64_apply(Link *l);
void sparc64_dyn_prepare(Link *l);
void sparc64_finalize_plt(Link *l);
uint64_t sparc64_plt_entry_addr(Link *l, int plt_idx);
/* main.c */
void link_enable_dynamic(Link *l, int shared, int pie);
int link_write(Link *l);

/* memory.c */
void link_build_headers(Link *l);
void link_build_image(Link *l);

/* relocout.c */
int relocout_run(Link *l);
void relocout_mark_sections(InputFile *f);

/* tls.c */
void tls_pre_layout(Link *l);
void tls_prepare(Link *l);
void tls_write_phdr(Link *l, Elf64_Phdr *p);
uint64_t tls_sym_st_value(Link *l, Symbol *s);
int tls_got_value_symbol(Link *l, Symbol *s, uint64_t *out);
int tls_got_value_local(Link *l, InputFile *f, uint32_t symidx, uint64_t *out);
static inline int tls_reloc_type(uint32_t type) {
    switch (type) {
    case R_X86_64_GOTTPOFF:
    case R_X86_64_TPOFF32:
    case R_X86_64_TPOFF64:
    case R_X86_64_DTPMOD64:
    case R_X86_64_DTPOFF32:
    case R_X86_64_DTPOFF64:
    case R_X86_64_TLSGD:
    case R_X86_64_TLSLD:
        return 1;
    default:
        return 0;
    }
}
int tls_reloc_prescan(Link *l, InputFile *f, InputSection *target, const Elf64_Rela *r,
                      Symbol *gs, InputSection *sym_isec, uint64_t sym_value,
                      int is_local, int is_abs, int is_zero, int weak_undef);
int tls_reloc_apply(Link *l, InputFile *f, InputSection *target, const Elf64_Rela *r,
                    Symbol *gs, InputSection *sym_isec, uint64_t sym_value,
                    int is_local, int is_abs, int is_zero, int weak_undef,
                    uint64_t P, int64_t A);

/* merge.c */
void merge_sections(Link *l);
uint64_t isec_addr(Link *l, InputSection *isec, uint64_t value);

/* script.c */
Script *script_load(Link *l, const char *path, int is_default);
void script_assign_inputs(Link *l, Script *s);
void script_prepare_symbols(Link *l, Script *s);
int script_layout(Link *l, Script *s);
void script_finalize(Link *l, Script *s);

/* i386.c */
int i386_target_requested(int argc, char **argv);
int i386_main(int argc, char **argv);

/* arm.c */
int arm32_target_requested(int argc, char **argv);
int arm32_main(int argc, char **argv);

#endif
