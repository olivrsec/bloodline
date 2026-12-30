#include "x86.h"
#include <stdarg.h>

typedef struct {
    u8 map, op, pfx;
    signed char reg;
    const char *mn, *ops;
    u8 kind, acc, fl;
    char x;
    u8 elem;
} Entry;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
static const Entry table[] = {
#include "x86_table.h"
#include "x86_sse.h"
};
#pragma GCC diagnostic pop
#define NENTRY (sizeof table / sizeof *table)
#define XSAVE_SIZE 2696 /* upper bound: legacy + avx + avx512 + pkru */

/* chain[map][op] is the first matching row, next[] links the rest. */
static short head[16][256], next_row[NENTRY];
static bool ready;

static void init(void) {
    memset(head, -1, sizeof head);
    for (int i = (int)NENTRY - 1; i >= 0; i--) {
        const Entry *e = &table[i];
        next_row[i] = head[e->map][e->op];
        head[e->map][e->op] = (short)i;
    }
    /* Ranges that encode a register or a condition in the opcode. */
    static const struct { u8 map, op, n; } span[] = {
        {1, 0x50, 8}, {1, 0x58, 8}, {1, 0x70, 16}, {1, 0x90, 8}, {1, 0xb0, 8},
        {1, 0xb8, 8}, {2, 0x40, 16}, {2, 0x80, 16}, {2, 0x90, 16}, {2, 0xc8, 8}};
    for (size_t s = 0; s < sizeof span / sizeof *span; s++)
        for (int k = 1; k < span[s].n; k++)
            head[span[s].map][span[s].op + k] = head[span[s].map][span[s].op];
    ready = true;
}

typedef struct {
    const u8 *p, *end;
    bool bad;
} Cur;

static u8 get8(Cur *c) {
    if (c->p >= c->end) return c->bad = true, 0;
    return *c->p++;
}

static i64 get_imm(Cur *c, int n) {
    u64 v = 0;
    for (int i = 0; i < n; i++) v |= (u64)get8(c) << (8 * i);
    if (n < 8) v = (u64)((i64)(v << (64 - 8 * n)) >> (64 - 8 * n));
    return (i64)v;
}

typedef struct {
    bool p66, f2, f3, a32, rexw, any_rex, vex, l, has_modrm;
    u8 r, x, b, vvvv, seg, modrm, mod, reg, rm;
    MemRef mem;
} Dec;

static void parse_modrm(Cur *c, Dec *d) {
    d->has_modrm = true;
    d->modrm = get8(c);
    d->mod = d->modrm >> 6;
    d->reg = d->modrm >> 3 & 7;
    d->rm = d->modrm & 7;
    if (d->mod == 3) return;
    MemRef m = {.base = -1, .index = -1, .scale = 1, .seg = d->seg, .a32 = d->a32};
    if (d->rm == 4) {
        u8 sib = get8(c);
        int idx = (sib >> 3 & 7) | d->x << 3;
        if (idx != 4) m.index = (signed char)idx, m.scale = (u8)(1 << (sib >> 6));
        if ((sib & 7) == 5 && d->mod == 0)
            m.disp = get_imm(c, 4);
        else
            m.base = (signed char)((sib & 7) | d->b << 3);
    } else if (d->rm == 5 && d->mod == 0) {
        m.base = RIP;
        m.disp = get_imm(c, 4);
    } else {
        m.base = (signed char)(d->rm | d->b << 3);
    }
    if (d->mod == 1) m.disp = get_imm(c, 1);
    if (d->mod == 2) m.disp = get_imm(c, 4);
    d->mem = m;
}

static int opsize(const Dec *d) { return d->rexw ? 8 : d->p66 ? 2 : 4; }

static int size_of(const Dec *d, char s) {
    switch (s) {
    case 'b': return 1;
    case 'w': return 2;
    case 'd': return 4;
    case 'q': return 8;
    case 'v': return opsize(d);
    case 'z': return opsize(d) == 2 ? 2 : 4;
    case 'y': return d->rexw ? 8 : 4;
    case 'x': return d->l ? 32 : 16;
    case 'o': return 16;
    }
    return 0; /* 'n' */
}

static Opnd gpr(const Dec *d, int r, int size) {
    Opnd o = {.type = O_REG, .size = (u16)size, .loc = GPR(r)};
    if (size == 1 && r >= 4 && r < 8 && !d->any_rex) o.loc = (u16)(GPR(r - 4) + 1);
    return o;
}
static Opnd reg_op(int loc, int size, int rw) {
    return (Opnd){.type = O_REG, .rw = (u8)rw, .size = (u16)size, .loc = (u16)loc};
}
static Opnd mem_op(int base, i64 disp, int size, int rw) {
    return (Opnd){.type = O_MEM, .rw = (u8)rw, .size = (u16)size,
                  .mem = {.base = (signed char)base, .index = -1, .scale = 1, .disp = disp}};
}
static void add(Insn *in, Opnd o) {
    if (in->nall < 8) in->op[in->nall++] = o;
}

static Opnd make_operand(Cur *c, const Dec *d, u8 opc, const char *s) {
    int n = size_of(d, s[1]);
    Opnd mem = {.type = O_MEM, .size = (u16)n, .mem = d->mem};
    Opnd o = {.size = (u16)n};
    int rm = d->rm | d->b << 3, reg = d->reg | d->r << 3;
    switch (s[0]) {
    case 'E': return d->mod == 3 ? gpr(d, rm, n) : mem;
    case 'R': return gpr(d, rm, n);
    case 'G': return gpr(d, reg, n);
    case 'M': return mem;
    case 'Z': return gpr(d, (opc & 7) | d->b << 3, n);
    case 'B': return gpr(d, d->vvvv, n);
    case 'A': return reg_op(GPR(RAX), n, 0);
    case 'C': return reg_op(GPR(RCX), 1, 0);
    case 'V': return reg_op(VEC_LOC(reg), n, 0);
    case 'W': if (d->mod != 3) return mem; /* fall through */
    case 'U': return reg_op(VEC_LOC(rm), n, 0);
    case 'H': return reg_op(VEC_LOC(d->vvvv), n, 0);
    case 'L': return reg_op(VEC_LOC((u8)get_imm(c, 1) >> 4), n, 0);
    case 'Q': if (d->mod != 3) return mem; /* fall through */
    case 'N': return reg_op(LOC_X87 + d->rm * 16, 8, 0);
    case 'P': return reg_op(LOC_X87 + d->reg * 16, 8, 0);
    case '1': o.type = O_IMM, o.imm = 1; return o; /* prints as a bare 1 */
    case 'I': o.type = O_IMM, o.imm = get_imm(c, n); return o;
    case 'J': n = n == 1 ? 1 : 4; o.type = O_REL, o.imm = get_imm(c, n); return o;
    case 'S': o.type = O_REG, o.loc = LOC_END, o.size = 2, o.imm = d->reg; return o;
    case 'X': mem.mem = (MemRef){.base = RSI, .index = -1, .scale = 1, .seg = d->seg}; return mem;
    case 'Y': mem.mem = (MemRef){.base = RDI, .index = -1, .scale = 1}; return mem;
    case 'O':
        mem.mem = (MemRef){.base = -1, .index = -1, .scale = 1, .seg = d->seg};
        mem.mem.disp = get_imm(c, 8);
        return mem;
    }
    return o;
}

/* Operands the assembly text does not show. */
static void add_implicit(Insn *in, const Entry *e, const Dec *d) {
    int n = in->nops ? in->op[0].size : 0;
    switch (in->kind) {
    case K_PUSH:
        add(in, reg_op(GPR(RSP), 8, RW));
        add(in, mem_op(RSP, -8, 8, WR));
        break;
    case K_POP: case K_RET:
        add(in, reg_op(GPR(RSP), 8, RW));
        add(in, mem_op(RSP, 0, 8, RD));
        break;
    case K_CALL:
        add(in, reg_op(GPR(RSP), 8, RW));
        add(in, mem_op(RSP, -8, 8, WR));
        break;
    case K_LEAVE:
        add(in, reg_op(GPR(RSP), 8, WR));
        add(in, reg_op(GPR(RBP), 8, RW));
        add(in, mem_op(RBP, 0, 8, RD));
        break;
    case K_MOVS: case K_CMPS:
        add(in, reg_op(GPR(RSI), 8, RW));
        add(in, reg_op(GPR(RDI), 8, RW));
        break;
    case K_STOS: case K_SCAS: add(in, reg_op(GPR(RDI), 8, RW)); break;
    case K_LODS: add(in, reg_op(GPR(RSI), 8, RW)); break;
    case K_CWIDE:
        n = opsize(d);
        add(in, reg_op(GPR(RAX), n, WR));
        add(in, reg_op(GPR(RAX), n / 2, RD));
        break;
    case K_CWD:
        n = opsize(d);
        add(in, reg_op(GPR(RDX), n, WR));
        add(in, reg_op(GPR(RAX), n, RD));
        break;
    case K_CMPXCHG: add(in, reg_op(GPR(RAX), n, RW)); break;
    case K_SYSCALL:
        add(in, reg_op(GPR(RAX), 8, RW));
        add(in, reg_op(GPR(RCX), 8, WR));
        add(in, reg_op(GPR(R11), 8, WR));
        break;
    case K_JCC:
        if (e->op >= 0xe0 && e->op <= 0xe3)
            add(in, reg_op(GPR(RCX), 8, e->op == 0xe3 ? RD : RW));
        break;
    }
    if (in->rep || in->repne)
        if (in->kind >= K_MOVS && in->kind <= K_SCAS) add(in, reg_op(GPR(RCX), 8, RW));

    switch (e->x) {
    case 'm':
        if (e->map == 4) { add(in, reg_op(VEC_LOC(0), 16, WR)); break; }
        if (n == 1) { add(in, reg_op(GPR(RAX), 2, RW)); break; }
        add(in, reg_op(GPR(RAX), n, RW));
        add(in, reg_op(GPR(RDX), n, WR));
        break;
    case 'd':
        if (n == 1) { add(in, reg_op(GPR(RAX), 2, RW)); break; }
        add(in, reg_op(GPR(RAX), n, RW));
        add(in, reg_op(GPR(RDX), n, RW));
        break;
    case 'i': add(in, reg_op(GPR(RCX), 4, WR)); break;
    case 't':
        add(in, reg_op(GPR(RAX), 4, WR));
        add(in, reg_op(GPR(RDX), 4, WR));
        break;
    case 'c':
        add(in, reg_op(GPR(RAX), 4, RW));
        add(in, reg_op(GPR(RBX), 4, WR));
        add(in, reg_op(GPR(RCX), 4, RW));
        add(in, reg_op(GPR(RDX), 4, WR));
        break;
    case 'x':
        n = d->rexw ? 8 : 4;
        in->op[0].size = (u16)(n * 2);
        if (d->rexw) strcpy(in->mn, "cmpxchg16b");
        add(in, reg_op(GPR(RAX), n, RW));
        add(in, reg_op(GPR(RDX), n, RW));
        add(in, reg_op(GPR(RBX), n, RD));
        add(in, reg_op(GPR(RCX), n, RD));
        break;
    case 'X':
        in->op[1].rw = WR;
        add(in, reg_op(GPR(RDX), in->op[0].size, RD));
        break;
    case 'r': add(in, reg_op(VEC_LOC(0), 16, RD)); break;
    case 'S': in->op[0].size = XSAVE_SIZE; break;
    case 'n':
        for (int i = 0; i < in->nops; i++) in->op[i].rw = 0;
        break;
    }
    if (!strcmp(in->mn, "xlat")) {
        add(in, reg_op(GPR(RAX), 1, RW));
        add(in, reg_op(GPR(RBX), 8, RD));
    } else if (!strcmp(in->mn, "sahf") || !strcmp(in->mn, "lahf")) {
        add(in, reg_op(GPR(RAX) + 1, 1, in->mn[0] == 's' ? RD : WR));
    } else if (!strcmp(in->mn, "pblendvb")) {
        add(in, reg_op(VEC_LOC(0), 16, RD));
    } else if (!strcmp(in->mn, "enter")) {
        add(in, reg_op(GPR(RSP), 8, RW));
        add(in, reg_op(GPR(RBP), 8, RW));
        add(in, mem_op(RSP, -8, 8, WR));
    }
}

/* Mnemonics and data flow that depend on more than the opcode. */
static void fix_up(Insn *in, const Entry *e, Dec *d, u8 opc) {
    static const char *const cc[] = {"o", "no", "b", "ae", "e", "ne", "be", "a",
                                     "s", "ns", "p", "np", "l", "ge", "le", "g"};
    char *q = strchr(in->mn, '?');
    if (q) in->cc = opc & 15, strcpy(q, cc[opc & 15]);
    bool regs = d->has_modrm && d->mod == 3;
    if (e->map == 10 && opc == 0x77 && d->l) strcpy(in->mn, "vzeroall");
    if (e->map == 1) {
        if (opc == 0x98) strcpy(in->mn, d->rexw ? "cdqe" : d->p66 ? "cbw" : "cwde");
        if (opc == 0x99) strcpy(in->mn, d->rexw ? "cqo" : d->p66 ? "cwd" : "cdq");
        if (opc == 0x90 && !d->b) {
            strcpy(in->mn, d->f3 ? "pause" : "nop");
            in->kind = K_NONE;
            in->nops = in->nall = 0;
        }
        if (opc >= 0xb8 && opc <= 0xbf && d->rexw) strcpy(in->mn, "movabs");
        if (opc == 0x63 && !d->rexw) in->op[0].size = 4, in->kind = K_MOV;
        if (opc == 0x8c && regs && in->op[0].size < 4) in->op[0].size = 2;
        if (opc == 0x8c && !regs) in->op[0].size = 2;
        if (opc == 0x8e && !regs) in->op[1].size = 2;
        /* xor r,r and sub r,r give zero whatever r held. */
        if ((e->op & ~3) == 0x30 || (e->op & ~3) == 0x28)
            if (regs && in->op[0].loc == in->op[1].loc) in->kind = K_NONE;
    }
    if (e->map == 2 && !d->vex) {
        if (opc == 0x01) {
            static const struct { u8 modrm; const char *mn; } sys[] = {
                {0xc1, "vmcall"}, {0xd0, "xgetbv"}, {0xd5, "xend"}, {0xd6, "xtest"}, {0xee, "rdpkru"},
                {0xef, "wrpkru"}, {0xf9, "rdtscp"}, {0xea, "saveprevssp"}, {0xe8, "setssbsy"}};
            strcpy(in->mn, "(system)");
            for (size_t i = 0; i < sizeof sys / sizeof *sys; i++)
                if (sys[i].modrm == d->modrm) strcpy(in->mn, sys[i].mn);
            if (d->modrm == 0xd0 || d->modrm == 0xee || d->modrm == 0xf9) {
                add(in, reg_op(GPR(RAX), 4, WR));
                add(in, reg_op(GPR(RDX), 4, WR));
                if (d->modrm == 0xf9) add(in, reg_op(GPR(RCX), 4, WR));
            }
        }
        if (opc == 0x1e && d->f3 && d->modrm == 0xfa)
            strcpy(in->mn, "endbr64"), in->nops = in->nall = 0;
        else if (opc == 0x1e && d->f3 && d->mod == 3 && d->reg == 1)
            strcpy(in->mn, d->rexw ? "rdsspq" : "rdsspd"), in->nops = in->nall = 1,
            in->op[0] = gpr(d, d->rm | d->b << 3, d->rexw ? 8 : 4);
        if (opc == 0xae && regs && !d->f3) {
            static const char *const f[] = {"", "", "", "", "", "lfence", "mfence", "sfence"};
            if (d->reg >= 5) strcpy(in->mn, f[d->reg]), in->nops = in->nall = 0, in->kind = K_NONE;
        }
        if (opc == 0xc7 && d->rexw && d->reg >= 3 && d->reg <= 5) strcat(in->mn, "64");
        if (opc == 0xae && d->rexw && !regs) strcat(in->mn, "64");
    }
    if (e->map == 2) {
        if ((opc == 0x6e || opc == 0x7e) && d->rexw && e->pfx != PF3)
            in->mn[strlen(in->mn) - 1] = 'q';
        if (opc == 0x12 && regs && !d->p66 && !d->f3 && !d->f2) {
            strcpy(in->mn, "movhlps");
            in->op[1] = reg_op(VEC_LOC(d->rm | d->b << 3) + 8, 8, RD);
        }
        if (opc == 0x16 && !d->f3) { /* writes the high half only */
            if (regs) strcpy(in->mn, "movlhps"), in->op[1] = reg_op(VEC_LOC(d->rm | d->b << 3), 8, RD);
            in->op[0].loc += 8, in->op[0].size = 8, in->op[0].rw = WR;
            in->kind = K_MOVLOW;
        }
        if (opc == 0x17) in->op[1].loc += 8, in->op[1].size = 8, in->kind = K_MOV;
        if (e->x == 'H' && regs) {
            in->kind = K_MOVLOW;
            in->op[0].size = in->op[1].size = d->f3 ? 4 : 8;
        } else if (e->x == 'H') {
            in->kind = K_MOV;
        }
        if (e->x == 'z' && regs) in->op[0].size = 16;
        /* pxor x,x  psub x,x are zero; pcmpeq x,x is all ones. */
        bool idiom = opc == 0xef || opc == 0x57 || (opc >= 0x74 && opc <= 0x76) ||
                     (opc >= 0xf8 && opc <= 0xfb);
        if (idiom && regs && e->kind != K_FPU && (d->reg | d->r << 3) == (d->rm | d->b << 3) &&
            (!d->vex || d->vvvv == (d->reg | d->r << 3)))
            in->kind = K_NONE;
    }
    if (e->map == 4 && opc >= 0x14 && opc <= 0x22 && d->mod != 3 && (e->x == 'b' || e->x == 'w' || e->elem))
        for (int i = 0; i < 2; i++)
            if (in->op[i].type == O_MEM) in->op[i].size = strchr(e->mn, 'b') ? 1 : 2;
    if (e->map == 2 && opc == 0xc4 && d->mod != 3) in->op[1].size = 2;
    if (e->map == 4 && d->rexw && (opc == 0x16 || opc == 0x22)) in->mn[strlen(in->mn) - 1] = 'q';
}

/* x87: only the memory operand and the length matter to the data flow. */
static void decode_x87(Insn *in, const Dec *d, u8 opc) {
    static const char *const memops[8][8] = {
        {"fadd4", "fmul4", "fcom4", "fcomp4", "fsub4", "fsubr4", "fdiv4", "fdivr4"},
        {"fld4", "", "fst4w", "fstp4w", "fldenv", "fldcw2", "fnstenv", "fnstcw2w"},
        {"fiadd4", "fimul4", "ficom4", "ficomp4", "fisub4", "fisubr4", "fidiv4", "fidivr4"},
        {"fild4", "fisttp4w", "fist4w", "fistp4w", "", "fldt", "", "fstpt"},
        {"fadd8", "fmul8", "fcom8", "fcomp8", "fsub8", "fsubr8", "fdiv8", "fdivr8"},
        {"fld8", "fisttp8w", "fst8w", "fstp8w", "frstor", "", "fnsave", "fnstsw2w"},
        {"fiadd2", "fimul2", "ficom2", "ficomp2", "fisub2", "fisubr2", "fidiv2", "fidivr2"},
        {"fild2", "fisttp2w", "fist2w", "fistp2w", "fbld", "fild8", "fbstp", "fistp8w"}};
    static const char *const d9[] = {
        "fchs", "fabs", "", "", "ftst", "fxam", "", "", "fld1", "fldl2t", "fldl2e", "fldpi",
        "fldlg2", "fldln2", "fldz", "", "f2xm1", "fyl2x", "fptan", "fpatan", "fxtract",
        "fprem1", "fdecstp", "fincstp", "fprem", "fyl2xp1", "fsqrt", "fsincos", "frndint",
        "fscale", "fsin", "fcos"};
    static const char *const regops[8][8] = {
        {"fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"},
        {"fld", "fxch", "fnop", "", "", "", "", ""},
        {"fcmovb", "fcmove", "fcmovbe", "fcmovu", "", "fucompp", "", ""},
        {"fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu", "fninit", "fucomi", "fcomi", ""},
        {"fadd", "fmul", "", "", "fsubr", "fsub", "fdivr", "fdiv"},
        {"ffree", "", "fst", "fstp", "fucom", "fucomp", "", ""},
        {"faddp", "fmulp", "", "fcompp", "fsubrp", "fsubp", "fdivrp", "fdivp"},
        {"", "", "", "", "fnstsw", "fucomip", "fcomip", ""}};
    int o = opc - 0xd8;
    in->kind = K_FPU;
    if (d->mod == 3) {
        const char *m = regops[o][d->reg];
        if (o == 1 && d->modrm >= 0xe0) m = d9[d->modrm - 0xe0];
        snprintf(in->mn, sizeof in->mn, "%s", *m ? m : "(bad)");
        if (o == 7 && d->modrm == 0xe0) add(in, reg_op(GPR(RAX), 2, WR)), in->nops = 1;
        if (o == 3 && d->reg == 4 && d->modrm == 0xe2) strcpy(in->mn, "fnclex");
        if ((o == 3 || o == 7) && (d->reg == 5 || d->reg == 6)) in->flags = FL_W;
        return;
    }
    const char *m = memops[o][d->reg];
    size_t n = strcspn(m, "248t");
    if (!strncmp(m, "fst", 3) && m[3] == 'p') n = strcspn(m + 4, "248t") + 4;
    else if (m[0] == 'f') n = 1 + strcspn(m + 1, "0123456789");
    if (o == 3 && (d->reg == 5 || d->reg == 7)) n = strlen(m) - 1;
    snprintf(in->mn, sizeof in->mn, "%.*s", (int)n, *m ? m : "(bad)");
    int size = m[n] == 't' ? 10 : m[n] ? m[n] - '0' : 28;
    if (!strcmp(m, "fnsave") || !strcmp(m, "frstor")) size = 108;
    if (!strcmp(m, "fbld") || !strcmp(m, "fbstp")) size = 10;
    bool store = m[0] && (m[strlen(m) - 1] == 'w' || !strcmp(m, "fstpt") || !strcmp(m, "fnstenv") ||
                          !strcmp(m, "fnsave") || !strcmp(m, "fbstp"));
    Opnd mem = {.type = O_MEM, .rw = store ? WR : RD, .size = (u16)size, .mem = d->mem};
    add(in, mem);
    in->nops = 1;
}

static const Entry *lookup(const Dec *d, int map, u8 opc) {
    int pfx = d->f3 ? PF3 : d->f2 ? PF2 : d->p66 ? P66 : P0;
    const Entry *found = NULL;
    for (int i = head[map][opc]; i >= 0; i = next_row[i]) {
        const Entry *e = &table[i];
        if (e->reg >= 0 && e->reg != d->reg) continue;
        if (e->pfx == pfx) return e;
        if (e->pfx == ANY && !found) found = e;
    }
    return found;
}

static bool one_byte_has_modrm(u8 o) {
    return (o < 0x40 && (o & 7) < 4) || o == 0x63 || o == 0x69 || o == 0x6b ||
           (o >= 0x80 && o <= 0x8f) || o == 0xc0 || o == 0xc1 || o == 0xc6 || o == 0xc7 ||
           (o >= 0xd0 && o <= 0xd3) || (o >= 0xd8 && o <= 0xdf) || o == 0xf6 || o == 0xf7 || o >= 0xfe;
}
static bool two_byte_has_modrm(u8 o) {
    return !(o == 0x05 || o == 0x0b || (o >= 0x30 && o <= 0x37) || o == 0x77 ||
             (o >= 0x80 && o <= 0x8f) || o == 0xa2 || (o >= 0xc8 && o <= 0xcf) || o == 0x06 ||
             o == 0x07 || o == 0x08 || o == 0x09 || o == 0xa0 || o == 0xa1 || o == 0xa8 ||
             o == 0xa9 || o == 0xaa);
}

int x86_decode(const u8 *code, size_t avail, Insn *in) {
    if (!ready) init();
    memset(in, 0, sizeof *in);
    Cur c = {code, code + (avail > 15 ? 15 : avail), false};
    Dec d = {0};
    u8 opc, rex = 0, evex_len = 0;
    int map = 1;

    for (;;) {
        opc = get8(&c);
        if (opc == 0x66) d.p66 = true;
        else if (opc == 0xf2) d.f2 = true, d.f3 = false;
        else if (opc == 0xf3) d.f3 = true, d.f2 = false;
        else if (opc == 0x67) d.a32 = true;
        else if (opc == 0x64) d.seg = 1;
        else if (opc == 0x65) d.seg = 2;
        else if (opc == 0xf0) in->lock = true;
        else if (opc == 0x2e || opc == 0x36 || opc == 0x3e || opc == 0x26) {}
        else break;
        if (c.bad) return 0;
    }
    if ((opc & 0xf0) == 0x40) {
        rex = opc;
        d.any_rex = true;
        d.rexw = rex >> 3 & 1, d.r = rex >> 2 & 1, d.x = rex >> 1 & 1, d.b = rex & 1;
        opc = get8(&c);
    }
    if (opc == 0x0f) {
        map = 2, opc = get8(&c);
        if (opc == 0x38) map = 3, opc = get8(&c);
        else if (opc == 0x3a) map = 4, opc = get8(&c);
    } else if (!rex && (opc == 0xc4 || opc == 0xc5 || opc == 0x62)) {
        d.vex = in->vex = true;
        d.any_rex = true;
        u8 b1 = get8(&c), pp;
        d.r = !(b1 >> 7);
        if (opc == 0xc5) {
            map = 2, pp = b1 & 3, d.l = b1 >> 2 & 1, d.vvvv = ~b1 >> 3 & 15;
        } else {
            u8 b2 = get8(&c);
            d.x = !(b1 >> 6 & 1), d.b = !(b1 >> 5 & 1);
            map = (b1 & (opc == 0x62 ? 7 : 31)) + 1;
            d.rexw = b2 >> 7, d.vvvv = ~b2 >> 3 & 15, pp = b2 & 3;
            if (opc == 0x62) in->evex = true, evex_len = get8(&c) >> 5 & 3;
            else d.l = b2 >> 2 & 1;
        }
        d.p66 = pp == 1, d.f3 = pp == 2, d.f2 = pp == 3;
        opc = get8(&c);
        if (map < 2 || map > 7) return 0;
    }
    if (map == 1 ? one_byte_has_modrm(opc) : map == 2 ? two_byte_has_modrm(opc) : true)
        parse_modrm(&c, &d);
    if (c.bad) return 0;

    const Entry *e = NULL;
    if (map <= 4 && !in->evex) {
        if (d.vex) e = lookup(&d, map + 8, opc);
        if (!e) e = lookup(&d, map, opc);
        /* Integer opcodes do not exist under VEX; there the slot means something else. */
        if (d.vex && e && e->map < 8 && !strpbrk(e->ops, "VWU")) e = NULL;
    }
    if (map == 1 && opc >= 0xd8 && opc <= 0xdf) {
        decode_x87(in, &d, opc);
        in->known = true;
    } else if (e) {
        snprintf(in->mn, sizeof in->mn, "%s%s", d.vex && e->map < 8 && e->mn[0] != 'v' ? "v" : "", e->mn);
        in->kind = e->kind, in->flags = e->fl, in->elem = e->elem;
        in->rep = d.f3, in->repne = d.f2;
        in->one = strchr(e->ops, '1') != NULL;
        in->known = true;
        for (const char *s = e->ops; *s; s += s[2] ? 3 : 2) add(in, make_operand(&c, &d, opc, s));
        in->nops = in->nall;
        for (int i = 0; i < in->nops; i++) in->op[i].rw = in->op[i].type >= O_IMM ? 0 : RD;
        if (in->nops) in->op[0].rw = e->acc;
        if (e->kind == K_XCHG || e->kind == K_XADD) in->op[1].rw = RW;
        if (e->x == '1' || (in->nops == 1 && in->op[0].type >= O_IMM)) in->op[0].rw = 0;
        /* The VEX form of a two-operand SSE instruction: dst, vvvv, src. */
        bool nds = d.vex && e->map < 8 &&
                   (e->x == 'h' || (e->x == 'l' && d.mod != 3) || (e->x == 'l' && d.mod == 3) ||
                    (e->x == 'H' && d.mod == 3) || e->x == 'd');
        fix_up(in, e, &d, opc);
        if (nds) {
            Opnd v = reg_op(VEC_LOC(d.vvvv), in->op[0].size, RD);
            if (e->x == 'd') {
                Opnd dst = v, src = in->op[0];
                dst.rw = WR, src.rw = RD;
                in->op[2] = in->op[1], in->op[1] = src, in->op[0] = dst;
            } else {
                for (int i = in->nops; i > 1; i--) in->op[i] = in->op[i - 1];
                in->op[1] = v;
                in->op[0].rw = WR;
                if (in->kind == K_MOVLOW) in->kind = K_MIX, in->op[0].size = 16, in->op[1].size = 16,
                    in->op[0].loc &= (u16)~31;
            }
            in->nops = ++in->nall;
        }
        add_implicit(in, e, &d);
    } else {
        snprintf(in->mn, sizeof in->mn, "%s", in->evex ? "(evex)" : d.vex ? "(vex)" : "(unknown)");
        in->kind = K_MIX;
        if (map == 1) {
            if (opc >= 0xe4 && opc <= 0xe7) get8(&c);
            else if (opc == 0xca) get_imm(&c, 2);
            else if ((opc >= 0x6c && opc <= 0x6f) || opc == 0xcb || opc == 0xcf || opc >= 0xec) {}
            else return 0;
            in->kind = K_NONE;
        }
        bool mask = d.vex && !in->evex && map == 2 &&
                    ((opc >= 0x41 && opc <= 0x4b) || (opc >= 0x90 && opc <= 0x99));
        if (mask) { /* AVX-512 mask registers are not tracked, moves to a gpr are */
            strcpy(in->mn, "(kmask)");
            in->kind = K_NONE;
            if (opc == 0x93) add(in, reg_op(GPR(d.reg | d.r << 3), 8, WR));
            if (opc >= 0x98) in->flags = FL_W;
        } else if (d.vex) {
            int n = in->evex ? 16 << (evex_len > 2 ? 2 : evex_len) : d.l ? 32 : 16;
            add(in, reg_op(VEC_LOC(d.reg | d.r << 3), n > 32 ? 32 : n, WR));
            add(in, reg_op(VEC_LOC(d.vvvv), n > 32 ? 32 : n, RD));
            Opnd m = {.type = O_MEM, .rw = RW, .size = (u16)n, .mem = d.mem};
            if (in->evex && d.mod == 1) m.mem.disp *= n; /* disp8*N, right for full vectors */
            add(in, d.mod == 3 ? reg_op(VEC_LOC(d.rm | d.b << 3), n > 32 ? 32 : n, RD) : m);
            in->nops = 3;
        }
        bool imm = map == 4 || (map == 2 && (opc == 0xc2 || (opc >= 0x70 && opc <= 0x73) ||
                                             (opc >= 0xc4 && opc <= 0xc6)));
        if (imm) get8(&c);
    }
    if (c.bad) return 0;
    in->len = (u8)(c.p - code);
    return in->len;
}

/* ------------------------------------------------------------ formatting -- */

const char *loc_name(u16 loc, unsigned size) {
    static const char *const r64[] = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                      "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
    static const char *const r32[] = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
                                      "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"};
    static const char *const r16[] = {"ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
                                      "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"};
    static const char *const r8[] = {"al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
                                     "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"};
    static const char *const hi[] = {"ah", "ch", "dh", "bh"};
    static char buf[4][16];
    static int turn;
    if (loc < LOC_FLAGS) {
        int r = loc / 8;
        if (size == 1 && loc % 8 == 1 && r < 4) return hi[r];
        return size == 1 ? r8[r] : size == 2 ? r16[r] : size == 4 ? r32[r] : r64[r];
    }
    if (loc == LOC_FLAGS) return "flags";
    if (loc == LOC_FSBASE) return "fs_base";
    if (loc == LOC_GSBASE) return "gs_base";
    char *b = buf[turn++ & 3];
    if (loc >= LOC_VEC && loc < LOC_END)
        snprintf(b, 16, "%cmm%d", size > 16 ? 'y' : 'x', (loc - LOC_VEC) / 32);
    else if (loc >= LOC_X87 && loc < LOC_VEC)
        snprintf(b, 16, "mm%d", (loc - LOC_X87) / 16 & 7);
    else
        snprintf(b, 16, "?");
    return b;
}

static void put(char **o, char *end, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void put(char **o, char *end, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(*o, (size_t)(end - *o), fmt, ap);
    va_end(ap);
    if (n > 0) *o += n < end - *o ? n : end - *o - 1;
}

static void put_mem(char **o, char *end, const Insn *in, const Opnd *p) {
    const char *sz = "";
    switch (p->size) {
    case 1: sz = "BYTE PTR "; break;
    case 2: sz = "WORD PTR "; break;
    case 4: sz = "DWORD PTR "; break;
    case 8: sz = "QWORD PTR "; break;
    case 10: sz = "TBYTE PTR "; break;
    case 16: sz = "XMMWORD PTR "; break;
    case 32: sz = "YMMWORD PTR "; break;
    }
    const MemRef *m = &p->mem;
    static const char *const seg[] = {"", "fs:", "gs:"};
    put(o, end, "%s%s", sz, seg[m->seg]);
    if (in->kind >= K_MOVS && in->kind <= K_SCAS)
        put(o, end, "%s", m->base == RDI ? "es:" : m->seg ? "" : "ds:");
    if (m->base < 0 && m->index < 0) {
        put(o, end, "%s0x%llx", m->seg ? "" : "ds:", (unsigned long long)m->disp);
        return;
    }
    put(o, end, "[");
    if (m->base == RIP) put(o, end, "rip");
    else if (m->base >= 0) put(o, end, "%s", loc_name(GPR(m->base), m->a32 ? 4 : 8));
    if (m->index >= 0)
        put(o, end, "%s%s*%d", m->base >= 0 ? "+" : "", loc_name(GPR(m->index), m->a32 ? 4 : 8), m->scale);
    if (m->disp < 0) put(o, end, "-0x%llx", (unsigned long long)-m->disp);
    else if (m->disp) put(o, end, "+0x%llx", (unsigned long long)m->disp);
    put(o, end, "]");
}

void x86_format(const Insn *in, u64 pc, char *out, size_t cap) {
    char *o = out, *end = out + cap;
    *o = 0;
    if (in->lock) put(&o, end, "lock ");
    if (in->kind >= K_MOVS && in->kind <= K_SCAS) {
        bool cmp = in->kind == K_CMPS || in->kind == K_SCAS;
        if (in->rep) put(&o, end, cmp ? "repz " : "rep ");
        if (in->repne) put(&o, end, "repnz ");
    }
    put(&o, end, "%s", in->mn);
    for (int i = 0; i < in->nops; i++) {
        const Opnd *p = &in->op[i];
        put(&o, end, "%s", i ? "," : " ");
        if (p->type == O_REG && p->loc == LOC_END) {
            static const char *const s[] = {"es", "cs", "ss", "ds", "fs", "gs", "?", "?"};
            put(&o, end, "%s", s[p->imm & 7]);
        } else if (p->type == O_REG) {
            put(&o, end, "%s", loc_name(p->loc, p->size));
        } else if (p->type == O_MEM) {
            put_mem(&o, end, in, p);
        } else if (p->type == O_REL) {
            put(&o, end, "0x%llx", (unsigned long long)(pc + in->len + (u64)p->imm));
        } else if (p->type == O_IMM) {
            /* Sign-extended to the width of the operation, unless it is a selector. */
            u64 v = (u64)p->imm;
            int w = in->kind == K_PUSH ? 8 : i && in->op[0].size ? in->op[0].size : p->size;
            if (in->op[0].type == O_REG && in->op[0].loc >= LOC_X87) w = p->size;
            if ((in->kind >= K_SHL && in->kind <= K_ROT) || in->kind == K_MIX) w = p->size;
            if (w < 8) v &= (1ULL << (8 * w)) - 1;
            bool one = in->one; /* rcl/rcr are K_MIX, so key on the implicit-1 operand, not the kind */
            put(&o, end, one ? "%llx" : "0x%llx", (unsigned long long)v);
        }
    }
}
