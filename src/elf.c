#include "elf.h"
#include "trace.h"
#include <elf.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct { u64 addr, size; const char *name; bool program, ifunc; } Sym;
static VEC(Sym) syms;
static VEC(const char *) slot_names;
static Map slots, alias;
static VEC(const char *) alias_names;

typedef struct { const u8 *p; size_t n; } File;

/* All offsets come from an untrusted file, so every access goes through here. */
static const void *at(File f, u64 off, u64 len) {
    return off <= f.n && len <= f.n - off ? f.p + off : NULL;
}
static const char *str_at(File f, const Elf64_Shdr *tab, u32 off) {
    if (off >= tab->sh_size) return NULL;
    const char *s = at(f, tab->sh_offset + off, 1);
    return s && memchr(s, 0, f.n - (size_t)((const u8 *)s - f.p)) ? s : NULL;
}

/* A quick up-front check so an unsupported binary fails with a clear message
 * instead of a confusing "cannot read code" once it is already running. */
const char *elf_unsupported_reason(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL; /* let the normal exec path report the open error */
    unsigned char e[20] = {0};
    ssize_t n = read(fd, e, sizeof e);
    close(fd);
    if (n < (ssize_t)sizeof e || memcmp(e, ELFMAG, SELFMAG)) return NULL; /* not ELF: a script or similar, let exec try */
    if (e[EI_CLASS] == ELFCLASS32) return "this is a 32-bit ELF; bloodline only records 64-bit x86-64";
    if (e[EI_CLASS] != ELFCLASS64) return "this is not a 64-bit ELF; bloodline only records 64-bit x86-64";
    u16 machine = (u16)(e[18] | e[19] << 8);
    if (machine != EM_X86_64) return "this is not an x86-64 ELF; bloodline only records 64-bit x86-64";
    return NULL;
}

void elf_load(const char *path, u64 base, bool is_program) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    struct stat st;
    if (fd < 0) return;
    if (fstat(fd, &st) || st.st_size < (off_t)sizeof(Elf64_Ehdr)) { close(fd); return; }
    /* Never unmapped: symbol names point into it. */
    File f = {mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0), (size_t)st.st_size};
    close(fd);
    if (f.p == MAP_FAILED) return;
    const Elf64_Ehdr *eh = at(f, 0, sizeof *eh);
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) || eh->e_ident[EI_CLASS] != ELFCLASS64) return;

    const Elf64_Phdr *ph = at(f, eh->e_phoff, (u64)eh->e_phnum * sizeof *ph);
    const Elf64_Shdr *sh = at(f, eh->e_shoff, (u64)eh->e_shnum * sizeof *sh);
    u64 first = UINT64_MAX;
    for (int i = 0; ph && i < eh->e_phnum; i++)
        if (ph[i].p_type == PT_LOAD && ph[i].p_vaddr < first) first = ph[i].p_vaddr & ~(u64)(PAGE - 1);
    u64 bias = eh->e_type == ET_DYN && first != UINT64_MAX ? base - first : 0;
    if (!sh) return;

    for (int i = 0; i < eh->e_shnum; i++) {
        const Elf64_Shdr *s = &sh[i];
        if (s->sh_link >= eh->e_shnum) continue;
        const Elf64_Shdr *link = &sh[s->sh_link];
        if (s->sh_type == SHT_SYMTAB || s->sh_type == SHT_DYNSYM) {
            const Elf64_Sym *y = at(f, s->sh_offset, s->sh_size);
            for (u64 k = 0; y && k < s->sh_size / sizeof *y; k++) {
                int type = ELF64_ST_TYPE(y[k].st_info);
                if ((type != STT_FUNC && type != STT_GNU_IFUNC && type != STT_NOTYPE) || !y[k].st_value ||
                    y[k].st_shndx == SHN_UNDEF) continue;
                const char *name = str_at(f, link, y[k].st_name);
                if (!name || !*name || (type == STT_NOTYPE && strcmp(name, "_start"))) continue;
                Sym v = {y[k].st_value + bias, y[k].st_size, name, is_program, type == STT_GNU_IFUNC};
                vec_push(&syms, v);
            }
        } else if (s->sh_type == SHT_RELA && link->sh_type == SHT_DYNSYM && link->sh_link < eh->e_shnum) {
            const Elf64_Rela *r = at(f, s->sh_offset, s->sh_size);
            const Elf64_Sym *y = at(f, link->sh_offset, link->sh_size);
            for (u64 k = 0; r && y && k < s->sh_size / sizeof *r; k++) {
                u32 type = ELF64_R_TYPE(r[k].r_info), si = ELF64_R_SYM(r[k].r_info);
                if ((type != R_X86_64_JUMP_SLOT && type != R_X86_64_GLOB_DAT) ||
                    si >= link->sh_size / sizeof *y) continue;
                const char *name = str_at(f, &sh[link->sh_link], y[si].st_name);
                if (!name || !*name) continue;
                map_put(&slots, r[k].r_offset + bias, (u32)slot_names.len);
                vec_push(&slot_names, name);
            }
        }
    }
    /* Name the PLT stubs after the slot they jump through. */
    const Elf64_Shdr *names = eh->e_shstrndx < eh->e_shnum ? &sh[eh->e_shstrndx] : NULL;
    for (int i = 0; names && i < eh->e_shnum; i++) {
        const char *n = str_at(f, names, sh[i].sh_name);
        if (!n || strncmp(n, ".plt", 4)) continue;
        const u8 *code = at(f, sh[i].sh_offset, sh[i].sh_size);
        u64 step = sh[i].sh_entsize == 8 ? 8 : 16;
        for (u64 o = 0; code && o + step <= sh[i].sh_size; o += step)
            for (u64 k = 0; k + 6 <= step; k++) {
                if (code[o + k] != 0xff || code[o + k + 1] != 0x25) continue;
                int32_t d;
                memcpy(&d, code + o + k + 2, 4);
                const char *t = elf_slot(sh[i].sh_addr + bias + o + k + 6 + (u64)(i64)d);
                if (!t) break;
                char *s = xcalloc(1, strlen(t) + 5);
                sprintf(s, "%s@plt", t);
                Sym v = {sh[i].sh_addr + bias + o, step, s, is_program, false};
                vec_push(&syms, v);
                break;
            }
    }
}

static int by_addr(const void *a, const void *b) {
    const Sym *x = a, *y = b;
    if (x->addr != y->addr) return x->addr < y->addr ? -1 : 1;
    /* Same address: plain names first, they read better than __aliases. */
    int ux = x->name[0] == '_', uy = y->name[0] == '_';
    return ux != uy ? ux - uy : strcmp(x->name, y->name);
}
void elf_sort(void) { if (syms.len) qsort(syms.data, syms.len, sizeof *syms.data, by_addr); }

u64 elf_symbol(const char *name) {
    for (size_t i = 0; i < syms.len; i++)
        if (syms.data[i].program && !strcmp(syms.data[i].name, name)) return syms.data[i].addr;
    return 0;
}

const char *elf_slot(u64 addr) {
    u32 *i = map_get(&slots, addr);
    return i ? slot_names.data[*i] : NULL;
}

/* First symbol at the highest address that is not above pc. */
static const Sym *find(u64 pc) {
    size_t lo = 0, hi = syms.len;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (syms.data[mid].addr <= pc) lo = mid + 1;
        else hi = mid;
    }
    if (!lo) return NULL;
    const Sym *s = &syms.data[lo - 1];
    while (s > syms.data && s[-1].addr == s->addr) s--;
    return s;
}

const char *sym_exact(u64 pc) {
    u32 *a = map_get(&alias, pc);
    if (a) return alias_names.data[*a];
    const Sym *s = find(pc);
    return s && s->addr == pc && !s->ifunc ? s->name : NULL;
}

const char *sym_at(u64 pc, u64 *off) {
    const Sym *s = find(pc);
    if (!s || (s->size ? pc - s->addr >= s->size : pc != s->addr)) return NULL;
    if (off) *off = pc - s->addr;
    u32 *a = map_get(&alias, s->addr);
    return a ? alias_names.data[*a] : s->name;
}

void sym_alias(u64 pc, const char *name) {
    if (map_get(&alias, pc)) return;
    const Sym *s = find(pc);
    if (s && s->addr == pc && !s->ifunc && strncmp(s->name, "__", 2)) return;
    map_put(&alias, pc, (u32)alias_names.len);
    vec_push(&alias_names, name);
}
