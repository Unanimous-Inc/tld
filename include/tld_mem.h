#ifndef TLD_MEM_H
#define TLD_MEM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Output kind flags for tld_link_memory(). */
#define TLD_MEM_PIE    1u   /* ET_DYN PIE executable (default: ET_EXEC) */
#define TLD_MEM_SHARED 2u   /* ET_DYN shared library (no interp, exports globals) */
#define TLD_MEM_STRIP  4u   /* omit .symtab/.strtab from the output image */
#define TLD_MEM_NOW    8u   /* bind immediately (DF_BIND_NOW) */

/* Return codes of tld_link_memory(). */
#define TLD_MEM_OK        0
#define TLD_MEM_EINVAL  (-1)
#define TLD_MEM_ELINK   (-2)  /* malformed input or link error; see tld_mem_error() */

/* One input ET_REL ELF image held in memory. The buffer is borrowed for the
 * duration of tld_link_memory() and is never modified. name is optional and
 * only used in diagnostics. */
typedef struct TldMemObj {
    const void *data;
    size_t size;
    const char *name;
} TldMemObj;

/* The linked ELF image, owned by the caller. Release it with tld_mem_free(). */
typedef struct TldMemImage {
    uint8_t *data;
    size_t size;
} TldMemImage;

/* Link n in-memory relocatable ELF objects into one executable or shared
 * library image without touching the filesystem or spawning a process.
 * Output flags are a combination of TLD_MEM_* (0 gives a static ET_EXEC).
 * Returns TLD_MEM_OK on success. */
int tld_link_memory(const TldMemObj *objs, size_t n, unsigned out_flags,
                    TldMemImage *out);

/* Free the image produced by tld_link_memory() and clear its fields. */
void tld_mem_free(TldMemImage *img);

/* Message for the last failed tld_link_memory() call on this thread. */
const char *tld_mem_error(void);

#ifdef __cplusplus
}
#endif

#endif
