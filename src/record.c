/* Runs the program one instruction at a time and writes down what changes. */
#include "record.h"
#include "elf.h"
#include <asm/prctl.h>
#include <cpuid.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/personality.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static pid_t pid;
static Trace *T;
static Map code_at;     /* pc -> index in T->code, NONE once overwritten */
static Map code_pages;  /* pages instructions were decoded from */
static Map stale;       /* pages unmapped since we last saw them */
static u32 ymm_offset;  /* of the upper ymm halves in the xsave area */
static Map fd_source;   /* fd -> source + 1, 0 when not an input */
static VEC(u32) src_pos;

/* ------------------------------------------------------- process access -- */

static size_t peek(u64 addr, void *out, size_t n) {
    size_t done = 0;
    while (done < n) { /* page by page, so a hole only loses its own page */
        size_t k = PAGE - (addr + done) % PAGE;
        if (k > n - done) k = n - done;
        struct iovec l = {(u8 *)out + done, k}, r = {(void *)(uintptr_t)(addr + done), k};
        if (process_vm_readv(pid, &l, 1, &r, 1, 0) != (ssize_t)k) break;
        done += k;
    }
    return done;
}

static bool wait_stop(int *status) {
    while (waitpid(pid, status, __WALL) < 0)
        if (errno != EINTR) die("waitpid: %s", strerror(errno));
    return WIFSTOPPED(*status);
}

static void run_to(u64 addr) {
    errno = 0;
    long old = ptrace(PTRACE_PEEKTEXT, pid, addr, 0);
    if (errno) die("cannot read code at 0x%llx", (unsigned long long)addr);
    ptrace(PTRACE_POKETEXT, pid, addr, (old & ~0xffL) | 0xcc);
    for (int status, sig = 0;; ) {
        ptrace(PTRACE_CONT, pid, 0, (long)sig);
        if (!wait_stop(&status)) die("the program ended before reaching 0x%llx", (unsigned long long)addr);
        sig = WSTOPSIG(status);
        if (sig == SIGTRAP) break;
    }
    ptrace(PTRACE_POKETEXT, pid, addr, old);
    struct user_regs_struct r;
    ptrace(PTRACE_GETREGS, pid, 0, &r);
    if (r.rip != addr + 1) die("stopped at 0x%llx instead of 0x%llx", r.rip, (unsigned long long)addr);
    r.rip = addr;
    ptrace(PTRACE_SETREGS, pid, 0, &r);
}

/* ---------------------------------------------------------------- model -- */

u32 name_id(Trace *t, const char *s) {
    static Map seen;
    u64 h = 0xcbf29ce484222325ULL;
    for (const char *p = s; *p; p++) h = (h ^ (u8)*p) * 0x100000001b3ULL;
    for (u32 *i; (i = map_get(&seen, h)); h++)
        if (!strcmp(t->names.data[*i], s)) return *i;
    map_put(&seen, h, (u32)t->names.len);
    vec_push(&t->names, xstrdup(s));
    return (u32)t->names.len - 1;
}

void model_read(const Trace *t, u64 addr, void *out, size_t n) {
    u8 *o = out;
    while (n) {
        size_t k = PAGE - addr % PAGE;
        if (k > n) k = n;
        const u8 *p = pages_get(&t->mem, addr);
        if (p) memcpy(o, p + addr % PAGE, k);
        else memset(o, 0, k);
        o += k, addr += k, n -= k;
    }
}
u64 model_u64(const Trace *t, u64 addr) {
    u64 v;
    model_read(t, addr, &v, 8);
    return v;
}

static void write_model(u64 addr, const u8 *p, size_t n) {
    while (n) {
        size_t k = PAGE - addr % PAGE;
        if (k > n) k = n;
        memcpy(pages_make(&T->mem, addr) + addr % PAGE, p, k);
        if (addr >= PAGE && map_get(&code_pages, addr / PAGE)) /* self-modifying code */
            for (u64 a = addr > 15 ? addr - 14 : 0; a < addr + k; a++) {
                u32 *c = map_get(&code_at, a);
                if (c) *c = NONE;
            }
        addr += k, p += k, n -= k;
    }
}

static void log_write(u32 step, u64 addr, const u8 *p, size_t n) {
    if (!n) return;
    Write w = {addr, step, (u32)n, (u32)T->data.len};
    vec_push(&T->writes, w);
    buf_put(&T->data, p, n);
    write_model(addr, p, n);
}

/* Log only the bytes that differ from the model, for writes of unknown extent. */
static void log_diff(u32 step, u64 addr, const u8 *p, size_t n, bool foreign) {
    for (size_t i = 0; i < n;) {
        u8 cur[PAGE];
        size_t k = PAGE - (addr + i) % PAGE;
        if (k > n - i) k = n - i;
        model_read(T, addr + i, cur, k);
        for (size_t j = 0; j < k;) {
            if (cur[j] == p[i + j]) { j++; continue; }
            size_t e = j;
            for (size_t same = 0; e < k && same < 8; e++) same = cur[e] == p[i + e] ? same + 1 : 0;
            while (cur[e - 1] == p[i + e - 1]) e--;
            log_write(step, addr + i + j, p + i + j, e - j);
            if (foreign) taint_clear(T, step, addr + i + j, e - j);
            j = e;
        }
        i += k;
    }
}

/* Make sure the model holds the pages of a span before an instruction uses it. */
static void touch(u32 step, u64 addr, size_t n) {
    if (addr < PAGE) return;
    for (u64 p = addr & ~(u64)(PAGE - 1); p < addr + n; p += PAGE) {
        u32 *old = map_get(&stale, p / PAGE);
        bool known = pages_get(&T->mem, p) != NULL;
        if (known && !(old && *old)) continue;
        u8 buf[PAGE];
        if (peek(p, buf, PAGE) != PAGE) continue;
        if (known) {
            log_diff(step, p, buf, PAGE, true);
            *old = 0;
        } else {
            Baseline b = {p, (u32)T->data.len};
            vec_push(&T->base, b);
            buf_put(&T->data, buf, PAGE);
            memcpy(pages_make(&T->mem, p), buf, PAGE);
        }
    }
}

/* ------------------------------------------------------------- registers -- */

static void gprs(const struct user_regs_struct *r, u64 out[19]) {
    const u64 v[19] = {r->rax, r->rcx, r->rdx, r->rbx, r->rsp, r->rbp, r->rsi, r->rdi, r->r8, r->r9,
                       r->r10, r->r11, r->r12, r->r13, r->r14, r->r15, r->eflags & ~0x100ULL,
                       r->fs_base, r->gs_base};
    memcpy(out, v, sizeof v);
}

static void read_vectors(u8 out[16][32]) {
    static u8 area[16384];
    struct iovec io = {area, sizeof area};
    memset(out, 0, 16 * 32);
    if (ptrace(PTRACE_GETREGSET, pid, NT_X86_XSTATE, &io)) return;
    u64 present;
    memcpy(&present, area + 512, 8);
    for (int i = 0; i < 16; i++) {
        if (present & 2) memcpy(out[i], area + 160 + i * 16, 16);
        if ((present & 4) && ymm_offset && io.iov_len >= ymm_offset + 256)
            memcpy(out[i] + 16, area + ymm_offset + i * 16, 16);
    }
}

/* ---------------------------------------------------------- instructions -- */

static u64 ea(const MemRef *m, const Insn *in, u64 pc) {
    u64 a = (u64)m->disp;
    if (m->base == RIP) a += pc + in->len;
    else if (m->base >= 0) a += reg_u64(T, m->base);
    if (m->index >= 0) a += reg_u64(T, m->index) * m->scale;
    if (m->a32) a = (u32)a;
    if (m->seg) a += model_u64(T, m->seg == 1 ? LOC_FSBASE : LOC_GSBASE);
    return a;
}

static u32 code_index(u64 pc) {
    u32 *hit = map_get(&code_at, pc);
    if (hit && *hit != NONE) return *hit;
    Code c = {.pc = pc};
    size_t n = peek(pc, c.bytes, 15);
    c.mapped = n > 0;
    if (!n || !x86_decode(c.bytes, n, &c.in)) {
        memset(&c.in, 0, sizeof c.in);
        strcpy(c.in.mn, n ? "(bad)" : "(no code)");
    }
    vec_push(&T->code, c);
    map_put(&code_at, pc, (u32)T->code.len - 1);
    map_put(&code_pages, pc / PAGE, 1);
    map_put(&code_pages, (pc + 14) / PAGE, 1);
    return (u32)T->code.len - 1;
}

static void resolve(Ctx *c) {
    const Insn *in = &c->code->in;
    c->nref = 0;
    bool str = in->kind >= K_MOVS && in->kind <= K_SCAS;
    if (str && (in->rep || in->repne) && !reg_u64(T, RCX)) return;
    for (int i = 0; i < in->nall && c->nref < 8; i++) {
        const Opnd *o = &in->op[i];
        if (in->kind == K_LEA && o->type == O_MEM) { /* lea reads registers, not memory */
            if (o->mem.base >= 0 && o->mem.base != RIP)
                c->ref[c->nref++] = (Ref){GPR(o->mem.base), 8, RD, 6};
            if (o->mem.index >= 0) c->ref[c->nref++] = (Ref){GPR(o->mem.index), 8, RD, 7};
            continue;
        }
        if (!o->rw || !o->size) continue;
        if (o->type == O_REG && o->loc < LOC_END)
            c->ref[c->nref++] = (Ref){o->loc, o->size, o->rw, (u8)i};
        else if (o->type == O_MEM)
            c->ref[c->nref++] = (Ref){ea(&o->mem, in, c->code->pc), o->size, o->rw, (u8)i};
    }
}

/* -------------------------------------------------------------- syscalls -- */

static u32 add_source(const char *name) {
    for (u32 i = 0; i < T->sources.len; i++)
        if (!strcmp(T->sources.data[i].name, name)) return i;
    Source s = {xstrdup(name)};
    vec_push(&T->sources, s);
    vec_push(&src_pos, 0);
    return (u32)T->sources.len - 1;
}

static u32 source_of(i64 fd) {
    u32 *s = map_get(&fd_source, (u64)(u32)fd);
    return s ? *s : 0;
}

static void add_input(u32 step, u32 src, u64 addr, size_t n) {
    u8 *buf = xrealloc(NULL, n);
    n = peek(addr, buf, n);
    for (u64 p = addr; p < addr + n; p += PAGE) touch(step, p, 1);
    if (n) touch(step, addr + n - 1, 1);
    log_write(step, addr, buf, n);
    detect_memwrite(T, step, addr, n);
    if (src) {
        taint_source(T, step, src - 1, src_pos.data[src - 1], addr, buf, n);
        src_pos.data[src - 1] += (u32)n;
    } else {
        taint_clear(T, step, addr, n);
    }
    free(buf);
}

static void after_syscall(u32 step, const RecordOpts *o, u64 nr, const u64 a[6], i64 ret) {
    bool ok = ret >= 0;
    struct iovec iov[16];
    switch (nr) {
    case SYS_read: case SYS_pread64: case SYS_recvfrom:
        if (ret > 0) add_input(step, source_of((i64)a[0]), a[1], (size_t)ret);
        break;
    case SYS_readv: case SYS_recvmsg: {
        u64 at = a[1], cnt = a[2];
        if (nr == SYS_recvmsg) {
            struct msghdr m;
            if (peek(a[1], &m, sizeof m) != sizeof m) break;
            at = (u64)(uintptr_t)m.msg_iov, cnt = m.msg_iovlen;
        }
        if (cnt > 16) cnt = 16;
        if (ret <= 0 || peek(at, iov, cnt * sizeof *iov) != cnt * sizeof *iov) break;
        size_t left = (size_t)ret;
        for (u64 i = 0; i < cnt && left; i++) {
            size_t n = iov[i].iov_len < left ? iov[i].iov_len : left;
            add_input(step, source_of((i64)a[0]), (u64)(uintptr_t)iov[i].iov_base, n);
            left -= n;
        }
        break;
    }
    case SYS_open: case SYS_openat: {
        if (!ok) break;
        char path[256] = {0};
        peek(a[nr == SYS_openat], path, sizeof path - 1);
        static const char *const sys[] = {"/etc/", "/usr/", "/lib", "/proc/", "/sys/", "/dev/"};
        bool skip = !o->taint_files;
        for (size_t i = 0; i < sizeof sys / sizeof *sys; i++) skip = skip || !strncmp(path, sys[i], strlen(sys[i]));
        map_put(&fd_source, (u64)ret, skip ? 0 : add_source(path) + 1);
        break;
    }
    case SYS_socket: case SYS_accept: case SYS_accept4:
        if (ok) map_put(&fd_source, (u64)ret, add_source("socket") + 1);
        break;
    case SYS_dup: case SYS_dup2: case SYS_dup3:
        if (ok) map_put(&fd_source, (u64)ret, source_of((i64)a[0]));
        break;
    case SYS_lseek:
        if (ok && source_of((i64)a[0])) src_pos.data[source_of((i64)a[0]) - 1] = (u32)ret;
        break;
    case SYS_close: map_put(&fd_source, (u64)(u32)a[0], 0); break;
    case SYS_clone: case SYS_clone3:
        T->threads = true;
        break;
    case SYS_munmap: case SYS_mmap: case SYS_mremap: case SYS_brk: {
        /* Whatever we knew about these pages may no longer hold. */
        u64 lo = nr == SYS_mmap ? (u64)ret : a[0], n = a[1];
        if (nr == SYS_brk || !ok) break;
        if (n < 1ULL << 32)
            for (u64 p = lo & ~(u64)(PAGE - 1); p < lo + n; p += PAGE)
                if (pages_get(&T->mem, p)) map_put(&stale, p / PAGE, 1);
        return;
    }
    }
    /* Everything else: compare what the pointer arguments point at. */
    if (nr == SYS_write || nr == SYS_exit_group || nr == SYS_brk) return;
    for (int i = 0; i < 6; i++) {
        if (a[i] < 0x10000 || a[i] >> 47) continue;
        for (u64 p = a[i] & ~(u64)(PAGE - 1), k = 0; k < 2; k++, p += PAGE) {
            u8 now[PAGE];
            if (pages_get(&T->mem, p) && peek(p, now, PAGE) == PAGE) log_diff(step, p, now, PAGE, true);
        }
    }
}

/* ----------------------------------------------------------------- setup -- */

static void load_maps(bool symbols) {
    char path[64], line[4400];
    snprintf(path, sizeof path, "/proc/%d/maps", pid);
    FILE *f = fopen(path, "r");
    if (!f) return;
    static VEC(char *) loaded;
    T->regions.len = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long long lo, hi, off;
        char perm[5] = {0};
        int at = 0;
        if (sscanf(line, "%llx-%llx %4s %llx %*s %*s %n", &lo, &hi, perm, &off, &at) < 4) continue;
        char *name = line + at;
        name[strcspn(name, "\n")] = 0;
        Region r = {lo, hi, xstrdup(name), {0}};
        memcpy(r.perm, perm, 5);
        vec_push(&T->regions, r);
        if (!symbols || name[0] != '/' || off) continue;
        bool seen = false;
        for (size_t i = 0; i < loaded.len; i++) seen = seen || !strcmp(loaded.data[i], name);
        if (seen) continue;
        vec_push(&loaded, xstrdup(name));
        elf_load(name, lo, !strcmp(name, T->program));
    }
    fclose(f);
    if (symbols) elf_sort();
}

const Region *region_of(const Trace *t, u64 a) {
    for (size_t i = 0; i < t->regions.len; i++)
        if (a >= t->regions.data[i].lo && a < t->regions.data[i].hi) return &t->regions.data[i];
    return NULL;
}
bool in_program(const Trace *t, u64 pc) {
    static const Region *last;
    if (!last || pc < last->lo || pc >= last->hi) last = region_of(t, pc);
    return last && !strcmp(last->name, t->program);
}

static u64 auxv(u64 key) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/auxv", pid);
    FILE *f = fopen(path, "r");
    u64 kv[2], v = 0;
    while (f && fread(kv, 8, 2, f) == 2)
        if (kv[0] == key) v = kv[1];
    if (f) fclose(f);
    return v;
}

static void child(const RecordOpts *o) {
    if (o->input) {
        int fd = open(o->input, O_RDONLY);
        if (fd < 0 || dup2(fd, 0) < 0) die("%s: %s", o->input, strerror(errno));
        if (fd) close(fd);
    }
    if (!o->aslr) personality(ADDR_NO_RANDOMIZE);
    cpu_set_t set;              /* one CPU: the kernel then never rewrites the rseq cpu ids */
    CPU_ZERO(&set);
    CPU_SET(0, &set);
    sched_setaffinity(0, sizeof set, &set);
    /* Plain SSE2 string functions are followed byte by byte. Eager binding keeps
     * the dynamic linker out of the recording. */
    setenv("GLIBC_TUNABLES",
           "glibc.cpu.hwcaps=-AVX,-AVX2,-AVX512F,-AVX512VL,-AVX512BW,-EVEX,-SSSE3,-SSE4_1,-SSE4_2,"
           "-ERMS,-FSRM,-AVX_Fast_Unaligned_Load,-AVX2_Usable,-AVX512F_Usable", 1);
    setenv("LD_BIND_NOW", "1", 1);
    ptrace(PTRACE_TRACEME, 0, 0, 0);
    /* execv for an explicit path: unlike execvp it has no ENOEXEC fallback to
     * /bin/sh, so a corrupt ELF reports an error instead of silently recording
     * the shell. Bare command names still get a PATH search via execvp. */
    if (strchr(o->argv[0], '/')) execv(o->argv[0], o->argv);
    else execvp(o->argv[0], o->argv);
    fprintf(stderr, "bloodline: %s: %s\n", o->argv[0], strerror(errno));
    _exit(127);
}

/* The program is at its entry point: find main without needing symbols. */
static u64 find_main(void) {
    u64 a = elf_symbol("main");
    for (int i = 0; !a && i < 300; i++) {
        struct user_regs_struct r;
        u8 b[15];
        Insn in;
        ptrace(PTRACE_GETREGS, pid, 0, &r);
        size_t n = peek(r.rip, b, 15);
        if (n && x86_decode(b, n, &in) && in.kind == K_CALL && in_program(T, r.rdi)) {
            const Region *g = region_of(T, r.rdi);
            if (g && g->perm[2] == 'x') return r.rdi; /* __libc_start_main(main, ...) */
        }
        int status;
        ptrace(PTRACE_SINGLESTEP, pid, 0, 0);
        if (!wait_stop(&status) || WSTOPSIG(status) != SIGTRAP) return 0;
    }
    return a;
}

/* Compare every page we know with the real thing. */
static void self_check(void) {
    for (size_t i = 0; i < T->mem.idx.cap; i++) {
        if (!T->mem.idx.used[i] || !T->mem.idx.key[i]) continue;
        u64 p = T->mem.idx.key[i] * PAGE;
        u32 *old = map_get(&stale, p / PAGE);
        u8 now[PAGE];
        if ((old && *old) || peek(p, now, PAGE) != PAGE) continue;
        const u8 *m = T->mem.pages.data[T->mem.idx.val[i]];
        for (u32 k = 0; k < PAGE; k++) T->wrong_bytes += now[k] != m[k];
        T->checked_bytes += PAGE;
        if (getenv("BLOODLINE_DEBUG") && memcmp(now, m, PAGE))
            for (u32 k = 0; k < PAGE; k++)
                if (now[k] != m[k]) { fprintf(stderr, "differs at %llx\n", (unsigned long long)(p + k)); break; }
    }
}

static bool handles(int sig) { /* does the program catch this signal? */
    char path[64], line[256];
    unsigned long long mask = 0;
    snprintf(path, sizeof path, "/proc/%d/status", pid);
    FILE *f = fopen(path, "r");
    while (f && fgets(line, sizeof line, f)) sscanf(line, "SigCgt: %llx", &mask);
    if (f) fclose(f);
    return mask >> (sig - 1) & 1;
}

/* ------------------------------------------------------------- main loop -- */

void record(Trace *t, const RecordOpts *o) {
    T = t;
    u32 a, b, c, d;
    if (__get_cpuid_count(0xd, 2, &a, &b, &c, &d)) ymm_offset = b;

    pid = fork();
    if (pid < 0) die("fork: %s", strerror(errno));
    if (!pid) child(o);
    int status;
    if (!wait_stop(&status)) {
        exit(127); /* exec failed, the child already said why */
    }
    ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_EXITKILL | PTRACE_O_TRACEEXIT | PTRACE_O_TRACEEXEC);

    char link[64], prog[4096] = {0};
    snprintf(link, sizeof link, "/proc/%d/exe", pid);
    if (readlink(link, prog, sizeof prog - 1) < 0) die("cannot read %s", link);
    t->program = xstrdup(prog);

    struct user_regs_struct r;
    run_to(auxv(AT_ENTRY));
    ptrace(PTRACE_GETREGS, pid, 0, &r);
    u64 entry_sp = r.rsp;
    load_maps(true);
    if (!t->regions.len) die("cannot read the memory map of the program");
    if (!o->from || strcmp(o->from, "entry")) {
        u64 at = !o->from ? find_main() : elf_symbol(o->from);
        if (!at && o->from) at = strtoull(o->from, NULL, 0);
        if (!at && o->from) die("no function called %s", o->from);
        ptrace(PTRACE_GETREGS, pid, 0, &r);
        if (at && at != r.rip) run_to(at);
        load_maps(true); /* libraries are mapped by now */
    }

    /* Initial state: registers, stack, and the program's own writable memory. */
    ptrace(PTRACE_GETREGS, pid, 0, &r);
    u64 old[19], now[19];
    u8 vec[16][32];
    gprs(&r, old);
    read_vectors(vec);
    write_model(0, (u8 *)old, sizeof old);
    write_model(LOC_VEC, vec[0], sizeof vec);
    Baseline regs = {0, (u32)t->data.len};
    vec_push(&t->base, regs);
    buf_put(&t->data, pages_get(&t->mem, 0), PAGE);
    for (size_t i = 0; i < t->regions.len; i++) {
        const Region *g = &t->regions.data[i];
        if (g->perm[1] == 'w' && !strcmp(g->name, t->program) && g->hi - g->lo < 1 << 20)
            touch(0, g->lo, g->hi - g->lo);
        if (!strcmp(g->name, "[stack]")) {
            u64 lo = r.rsp - PAGE;
            touch(0, lo, (g->hi - lo < 1 << 18 ? g->hi - lo : 1 << 18));
        }
    }

    u32 in0 = add_source("stdin");
    map_put(&fd_source, 0, in0 + 1);
    u64 argc = 0, ptr;
    peek(entry_sp, &argc, 8);
    for (u64 i = 1, env = 0; i < 4096; i++) {
        if (peek(entry_sp + 8 + i * 8, &ptr, 8) != 8) break;
        if (i >= argc) env = 1;
        if (i == argc) continue; /* the NULL after argv */
        if (!ptr || (env ? !o->taint_env : !o->taint_argv)) { if (env) break; continue; }
        char s[PAGE], name[300];
        size_t n = strnlen(s, peek(ptr, s, sizeof s));
        size_t skip = 0;
        if (env) {
            skip = strcspn(s, "=") + 1;
            if (skip > n) continue;
            snprintf(name, sizeof name, "$%.*s", (int)(skip - 1 > 250 ? 250 : skip - 1), s);
        } else {
            snprintf(name, sizeof name, "argv[%llu]", (unsigned long long)i);
        }
        touch(0, ptr, n + 1);
        taint_source(t, 0, add_source(name), 0, ptr + skip, (u8 *)s + skip, n - skip);
    }
    detect_init(t);

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int deliver = 0;
    bool alive = true;
    while (alive) {
        if (t->steps.len >= o->max_steps) { t->truncated = true; break; }
        u32 step = (u32)t->steps.len;
        u32 ci = code_index(r.rip);
        vec_push(&t->steps, ci);
        Code code = t->code.data[ci]; /* a copy: the vector may move */
        Ctx x = {.step = step, .code = &code};
        const Insn *in = &code.in;
        if (code.mapped && !in->known) t->unknown_insns++;
        resolve(&x);
        for (int i = 0; i < x.nref; i++) touch(step, x.ref[i].addr, x.ref[i].size);
        detect_before(t, &x);

        bool sys = in->kind == K_SYSCALL;
        u64 nr = old[RAX], arg[6] = {old[RDI], old[RSI], old[RDX], old[R10], old[R8], old[R9]};
        if (sys && (nr == SYS_write || nr == SYS_sendto) && (arg[0] == 1 || arg[0] == 2 || nr == SYS_sendto))
            if (arg[2] < 1 << 20) {
                touch(step, arg[1], arg[2]);
                u8 *out = xrealloc(NULL, arg[2]);
                buf_put(&t->output, out, peek(arg[1], out, arg[2]));
                free(out);
            }

    again:
        if (ptrace(PTRACE_SINGLESTEP, pid, 0, (long)deliver)) die("singlestep: %s", strerror(errno));
        deliver = 0;
        if (!wait_stop(&status)) { alive = false; break; }
        int sig = WSTOPSIG(status), event = status >> 16;
        if (event == PTRACE_EVENT_EXIT) {
            unsigned long code_word = 0;
            ptrace(PTRACE_GETEVENTMSG, pid, 0, &code_word);
            if (code_word & 0x7f) t->signal = (int)(code_word & 0x7f);
            else t->exit_code = (int)(code_word >> 8 & 0xff);
            if (sys) detect_syscall(t, step, nr, arg, 0);
            break;
        }
        if (event == PTRACE_EVENT_EXEC) {
            char what[4096] = {0};
            if (readlink(link, what, sizeof what - 1) < 0) strcpy(what, "another program");
            Buf m = {0};
            buf_printf(&m, "replaced itself with %s", what);
            buf_put(&m, "", 1);
            t->ended = (char *)m.data;
            detect_syscall(t, step, nr, arg, 0);
            clock_gettime(CLOCK_MONOTONIC, &t1);
            t->seconds = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
            ptrace(PTRACE_DETACH, pid, 0, 0); /* a shell stays usable */
            waitpid(pid, &status, 0);
            detect_end(t);
            return;
        }
        if (sig != SIGTRAP) {
            siginfo_t si = {0};
            ptrace(PTRACE_GETSIGINFO, pid, 0, &si);
            struct user_regs_struct q;
            ptrace(PTRACE_GETREGS, pid, 0, &q);
            bool fault = (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE) && si.si_code > 0;
            if (sig == SIGSTOP || sig == SIGWINCH || sig == SIGCHLD || (!fault && !handles(sig) && sig != SIGABRT &&
                sig != SIGKILL && sig != SIGTERM && sig != SIGINT && sig != SIGPIPE && sig != SIGALRM)) {
                deliver = sig == SIGSTOP ? 0 : sig;
                if (q.rip == r.rip && !(in->rep || in->repne)) goto again;
            } else if (handles(sig)) {
                /* The kernel builds a frame on the stack; the next step lands in the handler. */
                ptrace(PTRACE_SINGLESTEP, pid, 0, (long)sig);
                if (!wait_stop(&status)) { alive = false; break; }
                ptrace(PTRACE_GETREGS, pid, 0, &q);
                u64 lo = q.rsp, hi = old[RSP] > lo && old[RSP] - lo < 1 << 16 ? old[RSP] : lo + 4096;
                for (u64 p = lo & ~(u64)(PAGE - 1); p < hi; p += PAGE) {
                    u8 page[PAGE];
                    touch(step, p, 1);
                    if (peek(p, page, PAGE) == PAGE) log_diff(step, p, page, PAGE, true);
                }
            } else {
                t->signal = sig;
                t->fault_addr = fault ? (u64)(uintptr_t)si.si_addr : 0;
                deliver = sig;
                self_check();
                ptrace(PTRACE_CONT, pid, 0, (long)sig);
                while (wait_stop(&status)) ptrace(PTRACE_CONT, pid, 0, 0);
                alive = false;
                break;
            }
        }

        /* What changed? */
        ptrace(PTRACE_GETREGS, pid, 0, &r);
        x.next = r.rip;
        gprs(&r, now);
        taint_step(t, &x);
        bool vector = false;
        u32 expected = 0;
        for (int i = 0; i < x.nref; i++) {
            const Ref *f = &x.ref[i];
            if (!(f->rw & WR)) continue;
            if (f->addr < LOC_FLAGS) {
                u32 n = (u32)f->addr / 8;
                expected |= 1u << n;
                log_write(step, GPR(n), (u8 *)&now[n], 8);
            } else if (f->addr >= LOC_VEC && f->addr < LOC_END) {
                vector = true;
            } else if (f->addr >= PAGE) {
                u8 v[4096];
                size_t n = peek(f->addr, v, f->size);
                if (n) log_write(step, f->addr, v, n);
            }
        }
        /* The kernel restores every register at rt_sigreturn and sets them up on
         * handler entry; those changes are real, not decoder errors. */
        bool kernel_regs = sys && nr == SYS_rt_sigreturn;
        for (int i = 0; i < 16; i++)
            if (now[i] != old[i] && !(expected >> i & 1)) {
                if (sig == SIGTRAP && !kernel_regs) t->wrong_regs++;
                if (getenv("BLOODLINE_DEBUG") && sig == SIGTRAP && !kernel_regs)
                    fprintf(stderr, "unpredicted %s at step %u: %s\n", loc_name(GPR(i), 8), step, in->mn);
                log_write(step, GPR(i), (u8 *)&now[i], 8);
                taint_clear(t, step, GPR(i), 8);
            }
        for (int i = 16; i < 19; i++)
            if (now[i] != old[i]) log_write(step, LOC_FLAGS + (u64)(i - 16) * 8, (u8 *)&now[i], 8);
        if (vector || in->kind == K_ZERO) {
            u8 v[16][32];
            read_vectors(v);
            for (int i = 0; i < 16; i++) {
                bool hit = false;
                for (int k = 0; k < x.nref; k++)
                    hit = hit || ((x.ref[k].rw & WR) && (x.ref[k].addr & ~31ULL) == VEC_LOC(i));
                if (hit || memcmp(v[i], pages_get(&t->mem, 0) + VEC_LOC(i), 32))
                    log_write(step, VEC_LOC(i), v[i], 32);
            }
        }
        memcpy(old, now, sizeof old);
        if (sys) {
            after_syscall(step, o, nr, arg, (i64)now[RAX]);
            if (nr == SYS_mmap || nr == SYS_munmap || nr == SYS_brk || nr == SYS_mprotect) load_maps(false);
            detect_syscall(t, step, nr, arg, (i64)now[RAX]);
        }
        detect_after(t, &x);
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    t->seconds = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    if (alive) {
        self_check();
        if (t->truncated) { /* let it finish at full speed */
            ptrace(PTRACE_SETOPTIONS, pid, 0, 0);
            ptrace(PTRACE_DETACH, pid, 0, 0);
        } else {
            ptrace(PTRACE_CONT, pid, 0, 0);
        }
        waitpid(pid, &status, __WALL);
    }
    detect_end(t);
}
