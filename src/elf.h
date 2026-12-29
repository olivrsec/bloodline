/* Symbols of the program and its libraries, read from the files on disk. */
#ifndef BL_ELF_H
#define BL_ELF_H
#include "util.h"
/* Load one mapped file. `base` is where its first segment sits. */
void elf_load(const char *path, u64 base, bool is_program);
const char *elf_unsupported_reason(const char *path);
u64 elf_symbol(const char *name);         /* in the program itself, or 0 */
const char *elf_slot(u64 addr);           /* function a GOT slot belongs to, or NULL */
void sym_alias(u64 pc, const char *name); /* a better name, learned at run time */
void elf_sort(void);
#endif
