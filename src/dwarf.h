#ifndef TLD_DWARF_H
#define TLD_DWARF_H
#include "tld.h"

typedef struct {
    const uint8_t *p;
    size_t len;
} DW;

typedef struct {
    DW info, abbrev, str, line_str, ranges, rnglists, addr, str_offsets, types;
} DbgSecs;

typedef struct {
    uint64_t tag;
    int depth;
    const char *name;
    size_t name_len;
    int has_low, has_high, high_is_addr;
    uint64_t low, high;
    int has_ranges, ranges_is_index;
    uint64_t ranges_off;
    int is_cu;
    uint16_t version;
    uint8_t addr_size;
    int off_size;
    uint64_t str_offsets_base, addr_base, rnglists_base;
} DVisDie;

typedef struct {
    uint64_t offset;
    uint64_t size;
    uint16_t version;
    uint8_t unit_type;
    uint8_t addr_size;
    int off_size;
    uint64_t signature;
    uint64_t type_off;
    uint64_t die_start;
} DVisUnit;

typedef struct DwarfVisitor {
    void *ctx;
    int patch;
    const uint32_t *str_map;
    size_t str_map_n;
    void (*on_unit)(void *ctx, const DVisUnit *u);
    void (*on_die)(void *ctx, const DVisDie *d, const DVisUnit *u);
    void (*on_strp)(void *ctx, uint64_t off);
} DwarfVisitor;

void dwarf_sections(Link *l, DbgSecs *d);
void dwarf_run_info(const DbgSecs *ds, DwarfVisitor *v);
void dwarf_run_types(const DbgSecs *ds, DwarfVisitor *v);
void compact_debug(Link *l);
void gdb_index_build(Link *l);

#endif
