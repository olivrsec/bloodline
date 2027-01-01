#!/usr/bin/env python3
"""Compare the decoder with objdump over every instruction of real libraries.

usage: decoder.py DISASM_BINARY FILE... [--show N]
"""
import collections, itertools, re, subprocess, sys

PREFIX = re.compile(r"^((data16|cs|ds|es|ss|bnd|notrack|rex\S*|addr32|repz|repnz|rep)\s+)+")

def norm(s):
    s = s.split("#")[0].split("<")[0].strip()
    s = re.sub(r"^((data16|cs|ds|es|ss|bnd|notrack|rex\S*|addr32)\s+)+", "", s)
    if re.match(r"rep\S* (ret|nop)", s): s = s.split(None, 1)[1]
    s = re.sub(r"\s+", " ", s).replace("+0x0]", "]").replace("+riz*1", "").replace("{nf} ", "")
    if re.match(r"(j|call|xbegin|loop)\S* [0-9a-f]+$", s): s = s.replace(" ", " 0x")
    s = re.sub(r"\+0x(f{8}[0-9a-f]{8})", lambda m: "-" + hex(2**64 - int(m[1], 16)), s)
    if re.match(r"f\w+ st", s): s = s.split()[0]
    m = re.match(r"(v?)pclmul(h|l)q(h|l)qdq (.*)", s)
    if m: s = f"{m[1]}pclmulqdq {m[4]},{hex((m[2] == 'h') | (m[3] == 'h') << 4)}"
    if re.match(r"sha256rnds2", s): s = s.replace(",xmm0", "") if s.count(",") == 2 else s
    s = s.replace("xchg ax,ax", "nop").strip()
    return "(kmask)" if re.match(r"k(mov|ortest|or|and|unpck|x?n?or|test|add|shift)", s) else s

def rows(f):
    """Objdump's instructions, one at a time: for a browser the whole listing is many gigabytes."""
    with subprocess.Popen(["objdump", "-d", "-w", "-Mintel", "--insn-width=16", f],
                          stdout=subprocess.PIPE, text=True) as p:
        for l in p.stdout:
            c = l.rstrip("\n").split("\t")
            if len(c) == 3 and "(bad)" not in c[2]: yield c[0].strip(" :"), c[1].strip(), c[2]
    # Killed halfway, it would otherwise look like a shorter file that passed.
    if p.returncode: sys.exit(f"objdump failed on {f}: exit {p.returncode}")

def decoded(tool, f):
    """Each of objdump's instructions with our decoder's line for it."""
    it = rows(f)
    while batch := list(itertools.islice(it, 100000)):
        mine = subprocess.run([tool], input="\n".join(f"{a} {h}" for a, h, _ in batch) + "\n",
                              capture_output=True, text=True, check=True).stdout.splitlines()
        assert len(mine) == len(batch), (len(mine), len(batch))
        yield from zip(batch, mine)

def main():
    show = 0
    args = sys.argv[1:]
    if "--show" in args:
        i = args.index("--show"); show = int(args[i + 1]); del args[i:i + 2]
    tool, files = args[0], args[1:]
    total = badlen = textok = texttotal = 0
    wrong = collections.Counter(); sample = {}
    for f in files:
        for (a, h, t), m in decoded(tool, f):
            if h.startswith("8f") and t.startswith("v") or t.startswith("rex"): continue  # XOP, data
            total += 1
            _, ln, text = m.split("\t")
            want, got = norm(t), norm(text)
            if int(ln) != len(h.split()):
                badlen += 1; k = "LEN " + want.split()[0]
            elif h.startswith("62") or "nop" in want: continue
            else:
                texttotal += 1
                if want == got: textok += 1; continue
                k = want.split()[0]
            wrong[k] += 1; sample.setdefault(k, (h, want, got))
    print(f"{total} instructions, {badlen} wrong lengths, "
          f"text identical for {textok}/{texttotal} ({100 * textok / texttotal:.3f}%)")
    for k, n in wrong.most_common(show): print(f"{n:6} {k:14}", *sample[k], sep=" | ")
    sys.exit(badlen > 0 or textok / texttotal < 0.995)

main()
