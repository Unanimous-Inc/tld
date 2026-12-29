#ifndef TLD_SCRIPT_H
#define TLD_SCRIPT_H

#include "tld.h"

typedef struct Script Script;

typedef struct ScriptInput {
    char *spec;
    int is_lib;
} ScriptInput;

Script *script_load(Link *l, const char *path, int is_default);
int script_has_sections(Script *s);
size_t script_ninputs(Script *s);
ScriptInput *script_input(Script *s, size_t idx);
const char *script_input_dir(Script *s);
const char *script_path(Script *s);

void script_assign_inputs(Link *l, Script *s);
void script_prepare_symbols(Link *l, Script *s);
int script_layout(Link *l, Script *s);
void script_finalize(Link *l, Script *s);

#endif
