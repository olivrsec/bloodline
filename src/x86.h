/* x86-64 instruction decoder. Decodes one instruction into its operands,
 * including the implicit ones, and says which are read and which are written. */
#ifndef BL_X86_H
#define BL_X86_H
#include "util.h"

/* Registers have addresses below 4096, in the same space as memory. */
enum {
    LOC_GPR = 0x000,   /* 16 x 8 bytes: rax rcx rdx rbx rsp rbp rsi rdi r8.. */
    LOC_FLAGS = 0x080, /* 8 bytes */
    LOC_FSBASE = 0x088,
    LOC_GSBASE = 0x090,
    LOC_X87 = 0x100,   /* the x87/MMX register file: 8 x 16 bytes */
    LOC_VEC = 0x200,   /* 16 x 32 bytes: ymm0..ymm15 */
    LOC_END = 0x400
};
enum { RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15, RIP };
#define GPR(r) ((u16)(LOC_GPR + (r) * 8))
#define VEC_LOC(r) ((u16)(LOC_VEC + (r) * 32))

enum { RD = 1, WR = 2, RW = 3 };
enum { FL_W = 1, FL_R = 2 }; /* flags register: written, read */

/* How data moves from the read operands to the written ones. */
typedef enum {
    K_MIX,    /* every output byte depends on every input byte */
    K_NONE,   /* outputs do not depend on inputs */
    K_MOV,    /* op0 = op1, zero extended */
    K_MOVLOW, /* op0's low bytes = op1, the rest of op0 is kept */
    K_MOVHI,  /* op0's high half = op1's low half (movhps, movlhps) */
    K_MOVSX, K_LEA,
    K_ADD,    /* output byte i depends on input bytes 0..i */
    K_LOGIC, K_AND, K_SHL, K_SHR, K_ROT,
    K_CMP, K_TEST, K_PUSH, K_POP, K_CALL, K_RET, K_JMP, K_JCC, K_SETCC, K_CMOV,
    K_XCHG, K_XADD, K_CMPXCHG, K_LEAVE, K_MOVS, K_STOS, K_LODS, K_CMPS, K_SCAS,
    K_SYSCALL, K_BSWAP, K_CWIDE, K_CWD,
    K_PLANE,  /* vector op where each element only depends on its own lane */
    K_UNPCKL, K_UNPCKH, K_PSHUFD, K_PSLLDQ, K_PSRLDQ, K_PALIGNR, K_MOVMSK,
    K_BCAST, K_MUL, K_FPU, K_ZERO /* vzeroupper and friends */
} Kind;

typedef enum { O_NONE, O_REG, O_MEM, O_IMM, O_REL } OpType;

typedef struct {
    i64 disp;
    signed char base, index; /* register number, RIP, or -1 */
    u8 scale, seg;           /* seg: 0 none, 1 fs, 2 gs */
    bool a32;
} MemRef;

typedef struct {
    u8 type, rw;
    u16 size; /* bytes */
    u16 loc;  /* O_REG */
    i64 imm;  /* O_IMM; for O_REL the displacement from the next instruction */
    MemRef mem;
} Opnd;

typedef struct {
    u8 len, nops, nall; /* explicit operands, then implicit ones up to nall */
    u8 kind, flags, cc; /* cc: condition code of jcc, setcc, cmovcc */
    u8 elem;            /* K_PLANE: lane width in bytes */
    bool rep, repne, lock, vex, evex, known, one;
    char mn[20];
    Opnd op[8];
} Insn;

/* Decode up to `avail` bytes. Returns the length, or 0 when invalid. */
int x86_decode(const u8 *code, size_t avail, Insn *in);

/* Intel syntax, as objdump -M intel prints it. `pc` resolves branch targets. */
void x86_format(const Insn *in, u64 pc, char *out, size_t cap);
const char *loc_name(u16 loc, unsigned size);
#endif
