/* Opcode table. Columns: map, opcode, mandatory prefix, modrm.reg, mnemonic,
 * operands, data flow, access to operand 0, flags, extra.
 *
 * Operand codes are a letter for where and a letter for how large.
 *   E r/m gpr     G reg gpr     M memory      R r/m, register only
 *   Z gpr in the opcode         B gpr in vex.vvvv
 *   V reg xmm     W r/m xmm     U r/m xmm, register only    H xmm in vex.vvvv
 *   P reg mm      Q r/m mm      N r/m mm, register only     L xmm in imm8[7:4]
 *   A rax   D rdx   C cl   1 the constant 1   I immediate   J branch   O moffs
 *   b w d q  1 2 4 8     v operand size    z like v but at most 4
 *   y 4 or 8 (rex.w)     x 16 or 32 (vex.l)     o always 16
 *   t 10     s 6..10 far pointer     n size without meaning (lea, prefetch) */
#define ANY 0xff
#define P0 0
#define P66 1
#define PF3 2
#define PF2 3

/* --- one-byte map -------------------------------------------------------- */
#define ALU(o, n, k, acc, f)                                                    \
    {1, o + 0, ANY, -1, n, "Eb,Gb", k, acc, f, 0},                              \
    {1, o + 1, ANY, -1, n, "Ev,Gv", k, acc, f, 0},                              \
    {1, o + 2, ANY, -1, n, "Gb,Eb", k, acc, f, 0},                              \
    {1, o + 3, ANY, -1, n, "Gv,Ev", k, acc, f, 0},                              \
    {1, o + 4, ANY, -1, n, "Ab,Ib", k, acc, f, 0},                              \
    {1, o + 5, ANY, -1, n, "Av,Iz", k, acc, f, 0},                              \
    {1, 0x80, ANY, o / 8, n, "Eb,Ib", k, acc, f, 0},                            \
    {1, 0x81, ANY, o / 8, n, "Ev,Iz", k, acc, f, 0},                            \
    {1, 0x83, ANY, o / 8, n, "Ev,Ib", k, acc, f, 0},
ALU(0x00, "add", K_ADD, RW, FL_W)
ALU(0x08, "or", K_LOGIC, RW, FL_W)
ALU(0x10, "adc", K_ADD, RW, FL_W | FL_R)
ALU(0x18, "sbb", K_ADD, RW, FL_W | FL_R)
ALU(0x20, "and", K_AND, RW, FL_W)
ALU(0x28, "sub", K_ADD, RW, FL_W)
ALU(0x30, "xor", K_LOGIC, RW, FL_W)
ALU(0x38, "cmp", K_CMP, RD, FL_W)
#undef ALU
{1, 0x50, ANY, -1, "push", "Zq", K_PUSH, RD, 0, 0},
{1, 0x58, ANY, -1, "pop", "Zq", K_POP, WR, 0, 0},
{1, 0x63, ANY, -1, "movsxd", "Gv,Ed", K_MOVSX, WR, 0, 0},
{1, 0x68, ANY, -1, "push", "Iz", K_PUSH, RD, 0, 0},
{1, 0x69, ANY, -1, "imul", "Gv,Ev,Iz", K_MUL, WR, FL_W, 0},
{1, 0x6a, ANY, -1, "push", "Ib", K_PUSH, RD, 0, 0},
{1, 0x6b, ANY, -1, "imul", "Gv,Ev,Ib", K_MUL, WR, FL_W, 0},
{1, 0x70, ANY, -1, "j?", "Jb", K_JCC, RD, FL_R, 0},
{1, 0x84, ANY, -1, "test", "Eb,Gb", K_TEST, RD, FL_W, 0},
{1, 0x85, ANY, -1, "test", "Ev,Gv", K_TEST, RD, FL_W, 0},
{1, 0x86, ANY, -1, "xchg", "Eb,Gb", K_XCHG, RW, 0, 0},
{1, 0x87, ANY, -1, "xchg", "Ev,Gv", K_XCHG, RW, 0, 0},
{1, 0x88, ANY, -1, "mov", "Eb,Gb", K_MOV, WR, 0, 0},
{1, 0x89, ANY, -1, "mov", "Ev,Gv", K_MOV, WR, 0, 0},
{1, 0x8a, ANY, -1, "mov", "Gb,Eb", K_MOV, WR, 0, 0},
{1, 0x8b, ANY, -1, "mov", "Gv,Ev", K_MOV, WR, 0, 0},
{1, 0x8c, ANY, -1, "mov", "Ev,Sw", K_NONE, WR, 0, 0},
{1, 0x8d, ANY, -1, "lea", "Gv,Mn", K_LEA, WR, 0, 0},
{1, 0x8e, ANY, -1, "mov", "Sw,Ev", K_NONE, RD, 0, 0},
{1, 0x8f, ANY, 0, "pop", "Eq", K_POP, WR, 0, 0},
{1, 0x90, ANY, -1, "xchg", "Zv,Av", K_XCHG, RW, 0, 0},
{1, 0x98, ANY, -1, "cwde", "", K_CWIDE, RD, 0, 0},
{1, 0x99, ANY, -1, "cdq", "", K_CWD, RD, 0, 0},
{1, 0x9b, ANY, -1, "fwait", "", K_NONE, RD, 0, 0},
{1, 0x9c, ANY, -1, "pushf", "", K_PUSH, RD, FL_R, 0},
{1, 0x9d, ANY, -1, "popf", "", K_POP, RD, FL_W, 0},
{1, 0x9e, ANY, -1, "sahf", "", K_MIX, RD, FL_W, 0},
{1, 0x9f, ANY, -1, "lahf", "", K_MIX, RD, FL_R, 0},
{1, 0xa0, ANY, -1, "movabs", "Ab,Ob", K_MOV, WR, 0, 0},
{1, 0xa1, ANY, -1, "movabs", "Av,Ov", K_MOV, WR, 0, 0},
{1, 0xa2, ANY, -1, "movabs", "Ob,Ab", K_MOV, WR, 0, 0},
{1, 0xa3, ANY, -1, "movabs", "Ov,Av", K_MOV, WR, 0, 0},
{1, 0xa4, ANY, -1, "movs", "Yb,Xb", K_MOVS, WR, 0, 0},
{1, 0xa5, ANY, -1, "movs", "Yv,Xv", K_MOVS, WR, 0, 0},
{1, 0xa6, ANY, -1, "cmps", "Xb,Yb", K_CMPS, RD, FL_W, 0},
{1, 0xa7, ANY, -1, "cmps", "Xv,Yv", K_CMPS, RD, FL_W, 0},
{1, 0xa8, ANY, -1, "test", "Ab,Ib", K_TEST, RD, FL_W, 0},
{1, 0xa9, ANY, -1, "test", "Av,Iz", K_TEST, RD, FL_W, 0},
{1, 0xaa, ANY, -1, "stos", "Yb,Ab", K_STOS, WR, 0, 0},
{1, 0xab, ANY, -1, "stos", "Yv,Av", K_STOS, WR, 0, 0},
{1, 0xac, ANY, -1, "lods", "Ab,Xb", K_LODS, WR, 0, 0},
{1, 0xad, ANY, -1, "lods", "Av,Xv", K_LODS, WR, 0, 0},
{1, 0xae, ANY, -1, "scas", "Ab,Yb", K_SCAS, RD, FL_W, 0},
{1, 0xaf, ANY, -1, "scas", "Av,Yv", K_SCAS, RD, FL_W, 0},
{1, 0xb0, ANY, -1, "mov", "Zb,Ib", K_MOV, WR, 0, 0},
{1, 0xb8, ANY, -1, "mov", "Zv,Iv", K_MOV, WR, 0, 0},
#define SHIFT(reg, n, k, f)                                                     \
    {1, 0xc0, ANY, reg, n, "Eb,Ib", k, RW, f, 0},                               \
    {1, 0xc1, ANY, reg, n, "Ev,Ib", k, RW, f, 0},                               \
    {1, 0xd0, ANY, reg, n, "Eb,1b", k, RW, f, 0},                               \
    {1, 0xd1, ANY, reg, n, "Ev,1b", k, RW, f, 0},                               \
    {1, 0xd2, ANY, reg, n, "Eb,Cb", k, RW, f, 0},                               \
    {1, 0xd3, ANY, reg, n, "Ev,Cb", k, RW, f, 0},
SHIFT(0, "rol", K_ROT, FL_W)
SHIFT(1, "ror", K_ROT, FL_W)
SHIFT(2, "rcl", K_MIX, FL_W | FL_R)
SHIFT(3, "rcr", K_MIX, FL_W | FL_R)
SHIFT(4, "shl", K_SHL, FL_W)
SHIFT(5, "shr", K_SHR, FL_W)
SHIFT(6, "shl", K_SHL, FL_W)
SHIFT(7, "sar", K_SHR, FL_W)
#undef SHIFT
{1, 0xc2, ANY, -1, "ret", "Iw", K_RET, RD, 0, 0},
{1, 0xc3, ANY, -1, "ret", "", K_RET, RD, 0, 0},
{1, 0xc6, ANY, 0, "mov", "Eb,Ib", K_MOV, WR, 0, 0},
{1, 0xc7, ANY, 0, "mov", "Ev,Iz", K_MOV, WR, 0, 0},
{1, 0xc6, ANY, 7, "xabort", "Ib", K_NONE, RD, 0, 0},
{1, 0xc7, ANY, 7, "xbegin", "Jz", K_NONE, RD, 0, 0},
{1, 0xc8, ANY, -1, "enter", "Iw,Ib", K_MIX, RD, 0, 0},
{1, 0xc9, ANY, -1, "leave", "", K_LEAVE, RD, 0, 0},
{1, 0xcc, ANY, -1, "int3", "", K_NONE, RD, 0, 0},
{1, 0xcd, ANY, -1, "int", "Ib", K_NONE, RD, 0, 0},
{1, 0xd7, ANY, -1, "xlat", "", K_MIX, RD, 0, 0},
{1, 0xe0, ANY, -1, "loopne", "Jb", K_JCC, RD, FL_R, 0},
{1, 0xe1, ANY, -1, "loope", "Jb", K_JCC, RD, FL_R, 0},
{1, 0xe2, ANY, -1, "loop", "Jb", K_JCC, RD, 0, 0},
{1, 0xe3, ANY, -1, "jrcxz", "Jb", K_JCC, RD, 0, 0},
{1, 0xe8, ANY, -1, "call", "Jz", K_CALL, RD, 0, 0},
{1, 0xe9, ANY, -1, "jmp", "Jz", K_JMP, RD, 0, 0},
{1, 0xeb, ANY, -1, "jmp", "Jb", K_JMP, RD, 0, 0},
{1, 0xf4, ANY, -1, "hlt", "", K_NONE, RD, 0, 0},
{1, 0xf5, ANY, -1, "cmc", "", K_NONE, RD, FL_W | FL_R, 0},
{1, 0xf6, ANY, 0, "test", "Eb,Ib", K_TEST, RD, FL_W, 0},
{1, 0xf7, ANY, 0, "test", "Ev,Iz", K_TEST, RD, FL_W, 0},
{1, 0xf6, ANY, 1, "test", "Eb,Ib", K_TEST, RD, FL_W, 0},
{1, 0xf7, ANY, 1, "test", "Ev,Iz", K_TEST, RD, FL_W, 0},
{1, 0xf6, ANY, 2, "not", "Eb", K_LOGIC, RW, 0, 0},
{1, 0xf7, ANY, 2, "not", "Ev", K_LOGIC, RW, 0, 0},
{1, 0xf6, ANY, 3, "neg", "Eb", K_ADD, RW, FL_W, 0},
{1, 0xf7, ANY, 3, "neg", "Ev", K_ADD, RW, FL_W, 0},
{1, 0xf6, ANY, 4, "mul", "Eb", K_MIX, RD, FL_W, 'm'},
{1, 0xf7, ANY, 4, "mul", "Ev", K_MIX, RD, FL_W, 'm'},
{1, 0xf6, ANY, 5, "imul", "Eb", K_MIX, RD, FL_W, 'm'},
{1, 0xf7, ANY, 5, "imul", "Ev", K_MIX, RD, FL_W, 'm'},
{1, 0xf6, ANY, 6, "div", "Eb", K_MIX, RD, FL_W, 'd'},
{1, 0xf7, ANY, 6, "div", "Ev", K_MIX, RD, FL_W, 'd'},
{1, 0xf6, ANY, 7, "idiv", "Eb", K_MIX, RD, FL_W, 'd'},
{1, 0xf7, ANY, 7, "idiv", "Ev", K_MIX, RD, FL_W, 'd'},
{1, 0xf8, ANY, -1, "clc", "", K_NONE, RD, FL_W, 0},
{1, 0xf9, ANY, -1, "stc", "", K_NONE, RD, FL_W, 0},
{1, 0xfa, ANY, -1, "cli", "", K_NONE, RD, 0, 0},
{1, 0xfb, ANY, -1, "sti", "", K_NONE, RD, 0, 0},
{1, 0xfc, ANY, -1, "cld", "", K_NONE, RD, FL_W, 0},
{1, 0xfd, ANY, -1, "std", "", K_NONE, RD, FL_W, 0},
{1, 0xfe, ANY, 0, "inc", "Eb", K_ADD, RW, FL_W, 0},
{1, 0xff, ANY, 0, "inc", "Ev", K_ADD, RW, FL_W, 0},
{1, 0xfe, ANY, 1, "dec", "Eb", K_ADD, RW, FL_W, 0},
{1, 0xff, ANY, 1, "dec", "Ev", K_ADD, RW, FL_W, 0},
{1, 0xff, ANY, 2, "call", "Eq", K_CALL, RD, 0, 0},
{1, 0xff, ANY, 4, "jmp", "Eq", K_JMP, RD, 0, 0},
{1, 0xff, ANY, 6, "push", "Eq", K_PUSH, RD, 0, 0},

/* --- 0f map: general ----------------------------------------------------- */
{2, 0x00, ANY, 0, "sldt", "Ev", K_NONE, WR, 0, 0},
{2, 0x00, ANY, 1, "str", "Ev", K_NONE, WR, 0, 0},
{2, 0x01, ANY, -1, "", "", K_NONE, RD, 0, 0}, /* named by its modrm byte in fix_up */
{2, 0x05, ANY, -1, "syscall", "", K_SYSCALL, RD, 0, 0},
{2, 0x0b, ANY, -1, "ud2", "", K_NONE, RD, 0, 0},
{2, 0x0d, ANY, 1, "prefetchw", "Mb", K_NONE, 0, 0, 'n'},
{2, 0x18, ANY, 0, "prefetchnta", "Mb", K_NONE, 0, 0, 'n'},
{2, 0x18, ANY, 1, "prefetcht0", "Mb", K_NONE, 0, 0, 'n'},
{2, 0x18, ANY, 2, "prefetcht1", "Mb", K_NONE, 0, 0, 'n'},
{2, 0x18, ANY, 3, "prefetcht2", "Mb", K_NONE, 0, 0, 'n'},
{2, 0x1e, ANY, -1, "nop", "Ev", K_NONE, 0, 0, 'n'},
{2, 0x1f, ANY, -1, "nop", "Ev", K_NONE, 0, 0, 'n'},
{2, 0x31, ANY, -1, "rdtsc", "", K_NONE, RD, 0, 't'},
{2, 0x40, ANY, -1, "cmov?", "Gv,Ev", K_CMOV, RW, FL_R, 0},
{2, 0x77, P0, -1, "emms", "", K_FPU, RD, 0, 0},
{2, 0x80, ANY, -1, "j?", "Jz", K_JCC, RD, FL_R, 0},
{2, 0x90, ANY, -1, "set?", "Eb", K_SETCC, WR, FL_R, 0},
{2, 0xa2, ANY, -1, "cpuid", "", K_NONE, RD, 0, 'c'},
{2, 0xa3, ANY, -1, "bt", "Ev,Gv", K_TEST, RD, FL_W, 'b'},
{2, 0xa4, ANY, -1, "shld", "Ev,Gv,Ib", K_MIX, RW, FL_W, 0},
{2, 0xa5, ANY, -1, "shld", "Ev,Gv,Cb", K_MIX, RW, FL_W, 0},
{2, 0xab, ANY, -1, "bts", "Ev,Gv", K_MIX, RW, FL_W, 'b'},
{2, 0xac, ANY, -1, "shrd", "Ev,Gv,Ib", K_MIX, RW, FL_W, 0},
{2, 0xad, ANY, -1, "shrd", "Ev,Gv,Cb", K_MIX, RW, FL_W, 0},
{2, 0xae, P0, 0, "fxsave", "Mn", K_NONE, WR, 0, 'S'},
{2, 0xae, P0, 1, "fxrstor", "Mn", K_NONE, RD, 0, 'S'},
{2, 0xae, P0, 2, "ldmxcsr", "Md", K_NONE, RD, 0, 0},
{2, 0xae, P0, 3, "stmxcsr", "Md", K_NONE, WR, 0, 0},
{2, 0xae, P0, 4, "xsave", "Mn", K_NONE, WR, 0, 'S'},
{2, 0xae, P0, 5, "xrstor", "Mn", K_NONE, RD, 0, 'S'},
{2, 0xae, P0, 6, "xsaveopt", "Mn", K_NONE, WR, 0, 'S'},
{2, 0xae, P0, 7, "clflush", "Mb", K_NONE, 0, 0, 'n'},
{2, 0xae, P66, 6, "clwb", "Mb", K_NONE, 0, 0, 'n'},
{2, 0xae, P66, 7, "clflushopt", "Mb", K_NONE, 0, 0, 'n'},
{2, 0xae, PF3, 0, "rdfsbase", "Ry", K_NONE, WR, 0, 0},
{2, 0xae, PF3, 1, "rdgsbase", "Ry", K_NONE, WR, 0, 0},
{2, 0xae, PF3, 2, "wrfsbase", "Ry", K_NONE, RD, 0, 0},
{2, 0xae, PF3, 3, "wrgsbase", "Ry", K_NONE, RD, 0, 0},
{2, 0xae, PF3, 5, "incsspq", "Ry", K_NONE, RD, 0, 0},
{2, 0xaf, ANY, -1, "imul", "Gv,Ev", K_MUL, RW, FL_W, 0},
{2, 0xb0, ANY, -1, "cmpxchg", "Eb,Gb", K_CMPXCHG, RW, FL_W, 0},
{2, 0xb1, ANY, -1, "cmpxchg", "Ev,Gv", K_CMPXCHG, RW, FL_W, 0},
{2, 0xb3, ANY, -1, "btr", "Ev,Gv", K_MIX, RW, FL_W, 'b'},
{2, 0xb6, ANY, -1, "movzx", "Gv,Eb", K_MOV, WR, 0, 0},
{2, 0xb7, ANY, -1, "movzx", "Gv,Ew", K_MOV, WR, 0, 0},
{2, 0xb8, PF3, -1, "popcnt", "Gv,Ev", K_MIX, WR, FL_W, 0},
{2, 0xba, ANY, 4, "bt", "Ev,Ib", K_TEST, RD, FL_W, 0},
{2, 0xba, ANY, 5, "bts", "Ev,Ib", K_LOGIC, RW, FL_W, 0},
{2, 0xba, ANY, 6, "btr", "Ev,Ib", K_LOGIC, RW, FL_W, 0},
{2, 0xba, ANY, 7, "btc", "Ev,Ib", K_LOGIC, RW, FL_W, 0},
{2, 0xbb, ANY, -1, "btc", "Ev,Gv", K_MIX, RW, FL_W, 'b'},
{2, 0xbc, ANY, -1, "bsf", "Gv,Ev", K_MIX, RW, FL_W, 0},
{2, 0xbd, ANY, -1, "bsr", "Gv,Ev", K_MIX, RW, FL_W, 0},
{2, 0xbc, PF3, -1, "tzcnt", "Gv,Ev", K_MIX, WR, FL_W, 0},
{2, 0xbd, PF3, -1, "lzcnt", "Gv,Ev", K_MIX, WR, FL_W, 0},
{2, 0xbe, ANY, -1, "movsx", "Gv,Eb", K_MOVSX, WR, 0, 0},
{2, 0xbf, ANY, -1, "movsx", "Gv,Ew", K_MOVSX, WR, 0, 0},
{2, 0xc0, ANY, -1, "xadd", "Eb,Gb", K_XADD, RW, FL_W, 0},
{2, 0xc1, ANY, -1, "xadd", "Ev,Gv", K_XADD, RW, FL_W, 0},
{2, 0xc3, P0, -1, "movnti", "My,Gy", K_MOV, WR, 0, 0},
{2, 0xc7, ANY, 1, "cmpxchg8b", "Mq", K_MIX, RW, FL_W, 'x'},
{2, 0xc7, ANY, 3, "xrstors", "Mn", K_NONE, RD, 0, 'S'},
{2, 0xc7, ANY, 4, "xsavec", "Mn", K_NONE, WR, 0, 'S'},
{2, 0xc7, ANY, 5, "xsaves", "Mn", K_NONE, WR, 0, 'S'},
{2, 0xc7, P0, 6, "rdrand", "Rv", K_NONE, WR, FL_W, 0},
{2, 0xc7, P66, 6, "rdrand", "Rv", K_NONE, WR, FL_W, 0},
{2, 0xc7, P0, 7, "rdseed", "Rv", K_NONE, WR, FL_W, 0},
{2, 0xc7, PF3, 7, "rdpid", "Rq", K_NONE, WR, 0, 0},
{2, 0xc8, ANY, -1, "bswap", "Zv", K_BSWAP, RW, 0, 0},
{2, 0xff, ANY, -1, "ud0", "Gv,Ev", K_NONE, 0, 0, 'n'},
{3, 0xf0, P0, -1, "movbe", "Gv,Mv", K_BSWAP, WR, 0, 0},
{3, 0xf0, P66, -1, "movbe", "Gv,Mv", K_BSWAP, WR, 0, 0},
{3, 0xf1, P0, -1, "movbe", "Mv,Gv", K_BSWAP, WR, 0, 0},
{3, 0xf1, P66, -1, "movbe", "Mv,Gv", K_BSWAP, WR, 0, 0},
{3, 0xf0, PF2, -1, "crc32", "Gy,Eb", K_MIX, RW, 0, 0},
{3, 0xf1, PF2, -1, "crc32", "Gy,Ev", K_MIX, RW, 0, 0},
{3, 0xf6, P66, -1, "adcx", "Gy,Ey", K_ADD, RW, FL_W | FL_R, 0},
{3, 0xf6, PF3, -1, "adox", "Gy,Ey", K_ADD, RW, FL_W | FL_R, 0},
{3, 0xf5, P66, -1, "wrussq", "My,Gy", K_MOV, WR, 0, 0},
{3, 0xf6, P0, -1, "wrssq", "My,Gy", K_MOV, WR, 0, 0},
