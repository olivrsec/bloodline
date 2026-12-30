#!/bin/sh
# Exact-text regression for hand-picked encodings. The library comparison in
# decoder.py has a tolerance threshold, so a small text bug can slip under it;
# these cases must match objdump -Mintel byte for byte.
set -eu
cd "$(dirname "$0")/.."
D=build/disasm

# "bytes = expected disassembly"
cases='
d0 db = rcr bl,1
d1 d3 = rcl ebx,1
48 d1 d1 = rcl rcx,1
d1 54 fc 6e = rcl DWORD PTR [rsp+rdi*8+0x6e],1
d0 c8 = ror al,1
d1 e0 = shl eax,1
48 d1 f8 = sar rax,1
c1 e0 05 = shl eax,0x5
d3 e0 = shl eax,cl
'

fail=0 pass=0
IFS='
'
for line in $cases; do
    [ -n "$line" ] || continue
    bytes=${line%% = *}
    want=${line#* = }
    got=$(printf '0 %s\n' "$bytes" | $D | cut -f3)
    if [ "$got" = "$want" ]; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf '  FAIL  %-16s got "%s"  want "%s"\n' "$bytes" "$got" "$want"
    fi
done
printf 'decode text: %d ok, %d failed\n' "$pass" "$fail"
[ "$fail" = 0 ]
