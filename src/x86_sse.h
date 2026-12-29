/* Vector opcodes. Extra 'h': the VEX form takes a second source in vex.vvvv.
 * Extra 'H': same, but only when both operands are registers (movss, movsd).
 * Digits give the K_PLANE lane width: 1 2 4 8 bytes. */
#define S(m, o, p, n, ops, k, acc, x) {m, o, p, -1, n, ops, k, acc, 0, x},
#define PS4(o, n, k, l) /* ps pd ss sd */                                       \
    {2, o, P0, -1, n "ps", "Vx,Wx", k, RW, 0, 'h', l},                          \
    {2, o, P66, -1, n "pd", "Vx,Wx", k, RW, 0, 'h', l ? 8 : 0},                 \
    {2, o, PF3, -1, n "ss", "Vo,Wd", K_PLANE, RW, 0, 'h', 4},                   \
    {2, o, PF2, -1, n "sd", "Vo,Wq", K_PLANE, RW, 0, 'h', 8},
#define PB(m, o, n, l) /* packed integer, mmx and sse */                        \
    {m, o, P0, -1, n, "Pq,Qq", K_FPU, RW, 0, 0, 0},                             \
    {m, o, P66, -1, n, "Vx,Wx", K_PLANE, RW, 0, 'h', l},
#define PK(m, o, n, k, l)                                                       \
    {m, o, P0, -1, n, "Pq,Qq", K_FPU, RW, 0, 0, 0},                             \
    {m, o, P66, -1, n, "Vx,Wx", k, RW, 0, 'h', l},
#define X66(m, o, n, ops, k, acc, x, l) {m, o, P66, -1, n, ops, k, acc, 0, x, l},

S(2, 0x10, P0, "movups", "Vx,Wx", K_MOV, WR, 0)
S(2, 0x10, P66, "movupd", "Vx,Wx", K_MOV, WR, 0)
S(2, 0x10, PF3, "movss", "Vo,Wd", K_MOV, WR, 'H')
S(2, 0x10, PF2, "movsd", "Vo,Wq", K_MOV, WR, 'H')
S(2, 0x11, P0, "movups", "Wx,Vx", K_MOV, WR, 0)
S(2, 0x11, P66, "movupd", "Wx,Vx", K_MOV, WR, 0)
S(2, 0x11, PF3, "movss", "Wd,Vd", K_MOVLOW, WR, 'H')
S(2, 0x11, PF2, "movsd", "Wq,Vq", K_MOVLOW, WR, 'H')
S(2, 0x12, P0, "movlps", "Vq,Mq", K_MOVLOW, WR, 'l')
S(2, 0x12, P66, "movlpd", "Vq,Mq", K_MOVLOW, WR, 'l')
S(2, 0x12, PF3, "movsldup", "Vx,Wx", K_MIX, WR, 0)
S(2, 0x12, PF2, "movddup", "Vx,Wq", K_BCAST, WR, 0)
S(2, 0x13, P0, "movlps", "Mq,Vq", K_MOV, WR, 0)
S(2, 0x13, P66, "movlpd", "Mq,Vq", K_MOV, WR, 0)
{2, 0x14, P0, -1, "unpcklps", "Vx,Wx", K_UNPCKL, RW, 0, 'h', 4},
{2, 0x14, P66, -1, "unpcklpd", "Vx,Wx", K_UNPCKL, RW, 0, 'h', 8},
{2, 0x15, P0, -1, "unpckhps", "Vx,Wx", K_UNPCKH, RW, 0, 'h', 4},
{2, 0x15, P66, -1, "unpckhpd", "Vx,Wx", K_UNPCKH, RW, 0, 'h', 8},
S(2, 0x16, P0, "movhps", "Vo,Mq", K_MOVHI, RW, 'l')
S(2, 0x16, P66, "movhpd", "Vo,Mq", K_MOVHI, RW, 'l')
S(2, 0x16, PF3, "movshdup", "Vx,Wx", K_MIX, WR, 0)
S(2, 0x17, P0, "movhps", "Mq,Vo", K_MOVHI, WR, 0)
S(2, 0x17, P66, "movhpd", "Mq,Vo", K_MOVHI, WR, 0)
S(2, 0x28, P0, "movaps", "Vx,Wx", K_MOV, WR, 0)
S(2, 0x28, P66, "movapd", "Vx,Wx", K_MOV, WR, 0)
S(2, 0x29, P0, "movaps", "Wx,Vx", K_MOV, WR, 0)
S(2, 0x29, P66, "movapd", "Wx,Vx", K_MOV, WR, 0)
S(2, 0x2a, P0, "cvtpi2ps", "Vq,Qq", K_FPU, RW, 0)
S(2, 0x2a, P66, "cvtpi2pd", "Vo,Qq", K_FPU, RW, 0)
S(2, 0x2a, PF3, "cvtsi2ss", "Vd,Ey", K_MIX, RW, 'h')
S(2, 0x2a, PF2, "cvtsi2sd", "Vq,Ey", K_MIX, RW, 'h')
S(2, 0x2b, P0, "movntps", "Mx,Vx", K_MOV, WR, 0)
S(2, 0x2b, P66, "movntpd", "Mx,Vx", K_MOV, WR, 0)
S(2, 0x2c, P0, "cvttps2pi", "Pq,Wq", K_FPU, WR, 0)
S(2, 0x2c, P66, "cvttpd2pi", "Pq,Wo", K_FPU, WR, 0)
S(2, 0x2c, PF3, "cvttss2si", "Gy,Wd", K_MIX, WR, 0)
S(2, 0x2c, PF2, "cvttsd2si", "Gy,Wq", K_MIX, WR, 0)
S(2, 0x2d, P0, "cvtps2pi", "Pq,Wq", K_FPU, WR, 0)
S(2, 0x2d, P66, "cvtpd2pi", "Pq,Wo", K_FPU, WR, 0)
S(2, 0x2d, PF3, "cvtss2si", "Gy,Wd", K_MIX, WR, 0)
S(2, 0x2d, PF2, "cvtsd2si", "Gy,Wq", K_MIX, WR, 0)
{2, 0x2e, P0, -1, "ucomiss", "Vd,Wd", K_CMP, RD, FL_W, 0, 0},
{2, 0x2e, P66, -1, "ucomisd", "Vq,Wq", K_CMP, RD, FL_W, 0, 0},
{2, 0x2f, P0, -1, "comiss", "Vd,Wd", K_CMP, RD, FL_W, 0, 0},
{2, 0x2f, P66, -1, "comisd", "Vq,Wq", K_CMP, RD, FL_W, 0, 0},
S(2, 0x50, P0, "movmskps", "Gd,Ux", K_MOVMSK, WR, 0)
S(2, 0x50, P66, "movmskpd", "Gd,Ux", K_MOVMSK, WR, 0)
PS4(0x51, "sqrt", K_PLANE, 4)
{2, 0x52, P0, -1, "rsqrtps", "Vx,Wx", K_PLANE, WR, 0, 0, 4},
{2, 0x52, PF3, -1, "rsqrtss", "Vo,Wd", K_PLANE, RW, 0, 'h', 4},
{2, 0x53, P0, -1, "rcpps", "Vx,Wx", K_PLANE, WR, 0, 0, 4},
{2, 0x53, PF3, -1, "rcpss", "Vo,Wd", K_PLANE, RW, 0, 'h', 4},
{2, 0x54, P0, -1, "andps", "Vx,Wx", K_AND, RW, 0, 'h', 0},
{2, 0x54, P66, -1, "andpd", "Vx,Wx", K_AND, RW, 0, 'h', 0},
{2, 0x55, P0, -1, "andnps", "Vx,Wx", K_LOGIC, RW, 0, 'h', 0},
{2, 0x55, P66, -1, "andnpd", "Vx,Wx", K_LOGIC, RW, 0, 'h', 0},
{2, 0x56, P0, -1, "orps", "Vx,Wx", K_LOGIC, RW, 0, 'h', 0},
{2, 0x56, P66, -1, "orpd", "Vx,Wx", K_LOGIC, RW, 0, 'h', 0},
{2, 0x57, P0, -1, "xorps", "Vx,Wx", K_LOGIC, RW, 0, 'h', 0},
{2, 0x57, P66, -1, "xorpd", "Vx,Wx", K_LOGIC, RW, 0, 'h', 0},
PS4(0x58, "add", K_PLANE, 4)
PS4(0x59, "mul", K_PLANE, 4)
S(2, 0x5a, P0, "cvtps2pd", "Vx,Wq", K_MIX, WR, 0)
S(2, 0x5a, P66, "cvtpd2ps", "Vo,Wx", K_MIX, WR, 0)
S(2, 0x5a, PF3, "cvtss2sd", "Vq,Wd", K_MIX, RW, 'h')
S(2, 0x5a, PF2, "cvtsd2ss", "Vd,Wq", K_MIX, RW, 'h')
{2, 0x5b, P0, -1, "cvtdq2ps", "Vx,Wx", K_PLANE, WR, 0, 0, 4},
{2, 0x5b, P66, -1, "cvtps2dq", "Vx,Wx", K_PLANE, WR, 0, 0, 4},
{2, 0x5b, PF3, -1, "cvttps2dq", "Vx,Wx", K_PLANE, WR, 0, 0, 4},
PS4(0x5c, "sub", K_PLANE, 4)
PS4(0x5d, "min", K_PLANE, 4)
PS4(0x5e, "div", K_PLANE, 4)
PS4(0x5f, "max", K_PLANE, 4)
PK(2, 0x60, "punpcklbw", K_UNPCKL, 1)
PK(2, 0x61, "punpcklwd", K_UNPCKL, 2)
PK(2, 0x62, "punpckldq", K_UNPCKL, 4)
PK(2, 0x63, "packsswb", K_MIX, 0)
PB(2, 0x64, "pcmpgtb", 1)
PB(2, 0x65, "pcmpgtw", 2)
PB(2, 0x66, "pcmpgtd", 4)
PK(2, 0x67, "packuswb", K_MIX, 0)
PK(2, 0x68, "punpckhbw", K_UNPCKH, 1)
PK(2, 0x69, "punpckhwd", K_UNPCKH, 2)
PK(2, 0x6a, "punpckhdq", K_UNPCKH, 4)
PK(2, 0x6b, "packssdw", K_MIX, 0)
X66(2, 0x6c, "punpcklqdq", "Vx,Wx", K_UNPCKL, RW, 'h', 8)
X66(2, 0x6d, "punpckhqdq", "Vx,Wx", K_UNPCKH, RW, 'h', 8)
S(2, 0x6e, P0, "movd", "Pq,Ey", K_FPU, WR, 0)
X66(2, 0x6e, "movd", "Vo,Ey", K_MOV, WR, 0, 0)
S(2, 0x6f, P0, "movq", "Pq,Qq", K_FPU, WR, 0)
X66(2, 0x6f, "movdqa", "Vx,Wx", K_MOV, WR, 0, 0)
S(2, 0x6f, PF3, "movdqu", "Vx,Wx", K_MOV, WR, 0)
S(2, 0x70, P0, "pshufw", "Pq,Qq,Ib", K_FPU, WR, 0)
X66(2, 0x70, "pshufd", "Vx,Wx,Ib", K_PSHUFD, WR, 0, 4)
S(2, 0x70, PF3, "pshufhw", "Vx,Wx,Ib", K_MIX, WR, 0)
S(2, 0x70, PF2, "pshuflw", "Vx,Wx,Ib", K_MIX, WR, 0)
#define PSH(o, r, n, l)                                                         \
    {2, o, P0, r, n, "Nq,Ib", K_FPU, RW, 0, 0, 0},                              \
    {2, o, P66, r, n, "Ux,Ib", K_PLANE, RW, 0, 'd', l},
PSH(0x71, 2, "psrlw", 2)
PSH(0x71, 4, "psraw", 2)
PSH(0x71, 6, "psllw", 2)
PSH(0x72, 2, "psrld", 4)
PSH(0x72, 4, "psrad", 4)
PSH(0x72, 6, "pslld", 4)
PSH(0x73, 2, "psrlq", 8)
PSH(0x73, 6, "psllq", 8)
{2, 0x73, P66, 3, "psrldq", "Ux,Ib", K_PSRLDQ, RW, 0, 'd', 0},
{2, 0x73, P66, 7, "pslldq", "Ux,Ib", K_PSLLDQ, RW, 0, 'd', 0},
#undef PSH
PB(2, 0x74, "pcmpeqb", 1)
PB(2, 0x75, "pcmpeqw", 2)
PB(2, 0x76, "pcmpeqd", 4)
X66(2, 0x7c, "haddpd", "Vx,Wx", K_MIX, RW, 'h', 0)
S(2, 0x7c, PF2, "haddps", "Vx,Wx", K_MIX, RW, 'h')
X66(2, 0x7d, "hsubpd", "Vx,Wx", K_MIX, RW, 'h', 0)
S(2, 0x7d, PF2, "hsubps", "Vx,Wx", K_MIX, RW, 'h')
S(2, 0x7e, P0, "movd", "Ey,Pq", K_FPU, WR, 0)
X66(2, 0x7e, "movd", "Ey,Vy", K_MOV, WR, 0, 0)
S(2, 0x7e, PF3, "movq", "Vo,Wq", K_MOV, WR, 0)
S(2, 0x7f, P0, "movq", "Qq,Pq", K_FPU, WR, 0)
X66(2, 0x7f, "movdqa", "Wx,Vx", K_MOV, WR, 0, 0)
S(2, 0x7f, PF3, "movdqu", "Wx,Vx", K_MOV, WR, 0)
{2, 0xc2, P0, -1, "cmpps", "Vx,Wx,Ib", K_PLANE, RW, 0, 'h', 4},
{2, 0xc2, P66, -1, "cmppd", "Vx,Wx,Ib", K_PLANE, RW, 0, 'h', 8},
{2, 0xc2, PF3, -1, "cmpss", "Vo,Wd,Ib", K_PLANE, RW, 0, 'h', 4},
{2, 0xc2, PF2, -1, "cmpsd", "Vo,Wq,Ib", K_PLANE, RW, 0, 'h', 8},
S(2, 0xc4, P0, "pinsrw", "Pq,Ed,Ib", K_FPU, RW, 0)
X66(2, 0xc4, "pinsrw", "Vo,Ed,Ib", K_MIX, RW, 'h', 'w')
S(2, 0xc5, P0, "pextrw", "Gd,Nq,Ib", K_FPU, WR, 0)
X66(2, 0xc5, "pextrw", "Gd,Uo,Ib", K_MIX, WR, 0, 0)
S(2, 0xc6, P0, "shufps", "Vx,Wx,Ib", K_MIX, RW, 'h')
X66(2, 0xc6, "shufpd", "Vx,Wx,Ib", K_MIX, RW, 'h', 0)
X66(2, 0xd0, "addsubpd", "Vx,Wx", K_PLANE, RW, 'h', 8)
S(2, 0xd0, PF2, "addsubps", "Vx,Wx", K_PLANE, RW, 'h')
PK(2, 0xd1, "psrlw", K_MIX, 0)
PK(2, 0xd2, "psrld", K_MIX, 0)
PK(2, 0xd3, "psrlq", K_MIX, 0)
PB(2, 0xd4, "paddq", 8)
PB(2, 0xd5, "pmullw", 2)
X66(2, 0xd6, "movq", "Wq,Vq", K_MOV, WR, 0, 'z')
S(2, 0xd6, PF3, "movq2dq", "Vo,Nq", K_FPU, WR, 0)
S(2, 0xd6, PF2, "movdq2q", "Pq,Uq", K_FPU, WR, 0)
S(2, 0xd7, P0, "pmovmskb", "Gd,Nq", K_FPU, WR, 0)
X66(2, 0xd7, "pmovmskb", "Gd,Ux", K_MOVMSK, WR, 0, 1)
PB(2, 0xd8, "psubusb", 1)
PB(2, 0xd9, "psubusw", 2)
PB(2, 0xda, "pminub", 1)
PK(2, 0xdb, "pand", K_AND, 0)
PB(2, 0xdc, "paddusb", 1)
PB(2, 0xdd, "paddusw", 2)
PB(2, 0xde, "pmaxub", 1)
PK(2, 0xdf, "pandn", K_LOGIC, 0)
PB(2, 0xe0, "pavgb", 1)
PK(2, 0xe1, "psraw", K_MIX, 0)
PK(2, 0xe2, "psrad", K_MIX, 0)
PB(2, 0xe3, "pavgw", 2)
PB(2, 0xe4, "pmulhuw", 2)
PB(2, 0xe5, "pmulhw", 2)
X66(2, 0xe6, "cvttpd2dq", "Vo,Wx", K_MIX, WR, 0, 0)
S(2, 0xe6, PF3, "cvtdq2pd", "Vx,Wq", K_MIX, WR, 0)
S(2, 0xe6, PF2, "cvtpd2dq", "Vo,Wx", K_MIX, WR, 0)
S(2, 0xe7, P0, "movntq", "Mq,Pq", K_FPU, WR, 0)
X66(2, 0xe7, "movntdq", "Mx,Vx", K_MOV, WR, 0, 0)
PB(2, 0xe8, "psubsb", 1)
PB(2, 0xe9, "psubsw", 2)
PB(2, 0xea, "pminsw", 2)
PK(2, 0xeb, "por", K_LOGIC, 0)
PB(2, 0xec, "paddsb", 1)
PB(2, 0xed, "paddsw", 2)
PB(2, 0xee, "pmaxsw", 2)
PK(2, 0xef, "pxor", K_LOGIC, 0)
S(2, 0xf0, PF2, "lddqu", "Vx,Mx", K_MOV, WR, 0)
PK(2, 0xf1, "psllw", K_MIX, 0)
PK(2, 0xf2, "pslld", K_MIX, 0)
PK(2, 0xf3, "psllq", K_MIX, 0)
PB(2, 0xf4, "pmuludq", 8)
PB(2, 0xf5, "pmaddwd", 4)
PB(2, 0xf6, "psadbw", 8)
PB(2, 0xf8, "psubb", 1)
PB(2, 0xf9, "psubw", 2)
PB(2, 0xfa, "psubd", 4)
PB(2, 0xfb, "psubq", 8)
PB(2, 0xfc, "paddb", 1)
PB(2, 0xfd, "paddw", 2)
PB(2, 0xfe, "paddd", 4)
PK(3, 0x00, "pshufb", K_MIX, 0)
PK(3, 0x01, "phaddw", K_MIX, 0)
PK(3, 0x02, "phaddd", K_MIX, 0)
PK(3, 0x04, "pmaddubsw", K_PLANE, 2)
PB(3, 0x08, "psignb", 1)
PB(3, 0x0b, "pmulhrsw", 2)
{3, 0x1c, P66, -1, "pabsb", "Vx,Wx", K_PLANE, WR, 0, 0, 1},
{3, 0x1d, P66, -1, "pabsw", "Vx,Wx", K_PLANE, WR, 0, 0, 2},
{3, 0x1e, P66, -1, "pabsd", "Vx,Wx", K_PLANE, WR, 0, 0, 4},
X66(3, 0x10, "pblendvb", "Vx,Wx", K_MIX, RW, 0, 0)
{3, 0x17, P66, -1, "ptest", "Vx,Wx", K_TEST, RD, FL_W, 0, 0},
X66(3, 0x20, "pmovsxbw", "Vx,Wq", K_MIX, WR, 0, 0)
X66(3, 0x21, "pmovsxbd", "Vx,Wd", K_MIX, WR, 0, 0)
X66(3, 0x23, "pmovsxwd", "Vx,Wq", K_MIX, WR, 0, 0)
X66(3, 0x25, "pmovsxdq", "Vx,Wq", K_MIX, WR, 0, 0)
X66(3, 0x28, "pmuldq", "Vx,Wx", K_PLANE, RW, 'h', 8)
X66(3, 0x29, "pcmpeqq", "Vx,Wx", K_PLANE, RW, 'h', 8)
X66(3, 0x2a, "movntdqa", "Vx,Mx", K_MOV, WR, 0, 0)
X66(3, 0x2b, "packusdw", "Vx,Wx", K_MIX, RW, 'h', 0)
X66(3, 0x30, "pmovzxbw", "Vx,Wq", K_MIX, WR, 0, 0)
X66(3, 0x31, "pmovzxbd", "Vx,Wd", K_MIX, WR, 0, 0)
X66(3, 0x33, "pmovzxwd", "Vx,Wq", K_MIX, WR, 0, 0)
X66(3, 0x35, "pmovzxdq", "Vx,Wq", K_MIX, WR, 0, 0)
X66(3, 0x37, "pcmpgtq", "Vx,Wx", K_PLANE, RW, 'h', 8)
X66(3, 0x38, "pminsb", "Vx,Wx", K_PLANE, RW, 'h', 1)
X66(3, 0x39, "pminsd", "Vx,Wx", K_PLANE, RW, 'h', 4)
X66(3, 0x3a, "pminuw", "Vx,Wx", K_PLANE, RW, 'h', 2)
X66(3, 0x3b, "pminud", "Vx,Wx", K_PLANE, RW, 'h', 4)
X66(3, 0x3c, "pmaxsb", "Vx,Wx", K_PLANE, RW, 'h', 1)
X66(3, 0x3d, "pmaxsd", "Vx,Wx", K_PLANE, RW, 'h', 4)
X66(3, 0x3e, "pmaxuw", "Vx,Wx", K_PLANE, RW, 'h', 2)
X66(3, 0x3f, "pmaxud", "Vx,Wx", K_PLANE, RW, 'h', 4)
X66(3, 0x40, "pmulld", "Vx,Wx", K_PLANE, RW, 'h', 4)
X66(3, 0xdb, "aesimc", "Vo,Wo", K_MIX, WR, 0, 0)
X66(3, 0xdc, "aesenc", "Vx,Wx", K_MIX, RW, 'h', 0)
X66(3, 0xdd, "aesenclast", "Vx,Wx", K_MIX, RW, 'h', 0)
X66(3, 0xde, "aesdec", "Vx,Wx", K_MIX, RW, 'h', 0)
X66(3, 0xdf, "aesdeclast", "Vx,Wx", K_MIX, RW, 'h', 0)
X66(4, 0x0a, "roundss", "Vo,Wd,Ib", K_PLANE, RW, 'h', 4)
X66(4, 0x0b, "roundsd", "Vo,Wq,Ib", K_PLANE, RW, 'h', 8)
X66(4, 0x08, "roundps", "Vx,Wx,Ib", K_PLANE, WR, 0, 4)
X66(4, 0x09, "roundpd", "Vx,Wx,Ib", K_PLANE, WR, 0, 8)
X66(4, 0x0e, "pblendw", "Vx,Wx,Ib", K_PLANE, RW, 'h', 1)
{4, 0x0f, P0, -1, "palignr", "Pq,Qq,Ib", K_FPU, RW, 0, 0, 0},
{4, 0x0f, P66, -1, "palignr", "Vx,Wx,Ib", K_PALIGNR, RW, 0, 'h', 0},
X66(4, 0x14, "pextrb", "Ed,Vo,Ib", K_MIX, WR, 0, 'b')
X66(4, 0x15, "pextrw", "Ed,Vo,Ib", K_MIX, WR, 0, 'w')
X66(4, 0x16, "pextrd", "Ey,Vo,Ib", K_MIX, WR, 0, 0)
X66(4, 0x17, "extractps", "Ed,Vo,Ib", K_MIX, WR, 0, 0)
X66(4, 0x20, "pinsrb", "Vo,Ed,Ib", K_MIX, RW, 'h', 'b')
X66(4, 0x21, "insertps", "Vo,Wd,Ib", K_MIX, RW, 'h', 0)
X66(4, 0x22, "pinsrd", "Vo,Ey,Ib", K_MIX, RW, 'h', 0)
X66(4, 0x44, "pclmulqdq", "Vx,Wx,Ib", K_MIX, RW, 'h', 0)
{4, 0x60, P66, -1, "pcmpestrm", "Vo,Wo,Ib", K_MIX, RD, FL_W, 'm', 0},
{4, 0x61, P66, -1, "pcmpestri", "Vo,Wo,Ib", K_MIX, RD, FL_W, 'i', 0},
{4, 0x62, P66, -1, "pcmpistrm", "Vo,Wo,Ib", K_MIX, RD, FL_W, 'm', 0},
{4, 0x63, P66, -1, "pcmpistri", "Vo,Wo,Ib", K_MIX, RD, FL_W, 'i', 0},
S(3, 0xc8, P0, "sha1nexte", "Vo,Wo", K_MIX, RW, 0)
S(3, 0xc9, P0, "sha1msg1", "Vo,Wo", K_MIX, RW, 0)
S(3, 0xca, P0, "sha1msg2", "Vo,Wo", K_MIX, RW, 0)
S(3, 0xcb, P0, "sha256rnds2", "Vo,Wo", K_MIX, RW, 'r')
S(3, 0xcc, P0, "sha256msg1", "Vo,Wo", K_MIX, RW, 0)
S(3, 0xcd, P0, "sha256msg2", "Vo,Wo", K_MIX, RW, 0)
S(4, 0xcc, P0, "sha1rnds4", "Vo,Wo,Ib", K_MIX, RW, 0)
X66(4, 0xdf, "aeskeygenassist", "Vo,Wo,Ib", K_MIX, WR, 0, 0)

/* --- VEX only (map + 8) --------------------------------------------------- */
#define V(m, o, p, n, ops, k, acc, l) {m + 8, o, p, -1, n, ops, k, acc, 0, 0, l},
{2 + 8, 0x77, P0, -1, "vzeroupper", "", K_ZERO, RD, 0, 0, 0},
V(3, 0x18, P66, "vbroadcastss", "Vx,Wd", K_BCAST, WR, 4)
V(3, 0x19, P66, "vbroadcastsd", "Vx,Wq", K_BCAST, WR, 8)
V(3, 0x1a, P66, "vbroadcastf128", "Vx,Mo", K_BCAST, WR, 16)
V(3, 0x5a, P66, "vbroadcasti128", "Vx,Mo", K_BCAST, WR, 16)
V(3, 0x78, P66, "vpbroadcastb", "Vx,Wb", K_BCAST, WR, 1)
V(3, 0x79, P66, "vpbroadcastw", "Vx,Ww", K_BCAST, WR, 2)
V(3, 0x58, P66, "vpbroadcastd", "Vx,Wd", K_BCAST, WR, 4)
V(3, 0x59, P66, "vpbroadcastq", "Vx,Wq", K_BCAST, WR, 8)
V(3, 0x36, P66, "vpermd", "Vx,Hx,Wx", K_MIX, WR, 0)
V(3, 0x8c, P66, "vpmaskmovd", "Vx,Hx,Mx", K_MIX, WR, 0)
V(3, 0x8e, P66, "vpmaskmovd", "Mx,Hx,Vx", K_MIX, WR, 0)
V(3, 0x45, P66, "vpsrlvd", "Vx,Hx,Wx", K_PLANE, WR, 4)
V(3, 0x46, P66, "vpsravd", "Vx,Hx,Wx", K_PLANE, WR, 4)
V(3, 0x47, P66, "vpsllvd", "Vx,Hx,Wx", K_PLANE, WR, 4)
V(4, 0x00, P66, "vpermq", "Vx,Wx,Ib", K_MIX, WR, 0)
V(4, 0x01, P66, "vpermpd", "Vx,Wx,Ib", K_MIX, WR, 0)
V(4, 0x04, P66, "vpermilps", "Vx,Wx,Ib", K_MIX, WR, 0)
V(4, 0x05, P66, "vpermilpd", "Vx,Wx,Ib", K_MIX, WR, 0)
V(4, 0x02, P66, "vpblendd", "Vx,Hx,Wx,Ib", K_PLANE, WR, 1)
V(4, 0x06, P66, "vperm2f128", "Vx,Hx,Wx,Ib", K_MIX, WR, 0)
V(4, 0x46, P66, "vperm2i128", "Vx,Hx,Wx,Ib", K_MIX, WR, 0)
V(4, 0x18, P66, "vinsertf128", "Vx,Hx,Wo,Ib", K_MIX, WR, 0)
V(4, 0x38, P66, "vinserti128", "Vx,Hx,Wo,Ib", K_MIX, WR, 0)
V(4, 0x19, P66, "vextractf128", "Wo,Vx,Ib", K_MIX, WR, 0)
V(4, 0x39, P66, "vextracti128", "Wo,Vx,Ib", K_MIX, WR, 0)
V(4, 0x4a, P66, "vblendvps", "Vx,Hx,Wx,Lx", K_PLANE, WR, 4)
V(4, 0x4b, P66, "vblendvpd", "Vx,Hx,Wx,Lx", K_PLANE, WR, 8)
V(4, 0x4c, P66, "vpblendvb", "Vx,Hx,Wx,Lx", K_PLANE, WR, 1)
{3 + 8, 0xf2, P0, -1, "andn", "Gy,By,Ey", K_LOGIC, WR, FL_W, 0, 0},
{3 + 8, 0xf3, P0, 1, "blsr", "By,Ey", K_MIX, WR, FL_W, 0, 0},
{3 + 8, 0xf3, P0, 2, "blsmsk", "By,Ey", K_MIX, WR, FL_W, 0, 0},
{3 + 8, 0xf3, P0, 3, "blsi", "By,Ey", K_MIX, WR, FL_W, 0, 0},
{3 + 8, 0xf5, P0, -1, "bzhi", "Gy,Ey,By", K_MIX, WR, FL_W, 0, 0},
{3 + 8, 0xf5, PF3, -1, "pext", "Gy,By,Ey", K_MIX, WR, 0, 0, 0},
{3 + 8, 0xf5, PF2, -1, "pdep", "Gy,By,Ey", K_MIX, WR, 0, 0, 0},
{3 + 8, 0xf6, PF2, -1, "mulx", "Gy,By,Ey", K_MIX, WR, 0, 'X', 0},
{3 + 8, 0xf7, P0, -1, "bextr", "Gy,Ey,By", K_MIX, WR, FL_W, 0, 0},
{3 + 8, 0xf7, P66, -1, "shlx", "Gy,Ey,By", K_MIX, WR, 0, 0, 0},
{3 + 8, 0xf7, PF2, -1, "shrx", "Gy,Ey,By", K_MIX, WR, 0, 0, 0},
{3 + 8, 0xf7, PF3, -1, "sarx", "Gy,Ey,By", K_MIX, WR, 0, 0, 0},
{4 + 8, 0xf0, PF2, -1, "rorx", "Gy,Ey,Ib", K_MIX, WR, 0, 0, 0},
