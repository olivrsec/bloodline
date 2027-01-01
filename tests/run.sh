#!/bin/sh
# End to end: each example must raise the finding it is named for, the safe one
# must raise nothing, and every run must match the real process byte for byte.
set -eu
cd "$(dirname "$0")/.."
BL=./bloodline
pass=0 fail=0
# Inputs are in octal: sh may be dash, whose printf leaves \x01 as it is.
check() { # name  input(printf-escaped)  expected-kind-or-"none"
    j=$(mktemp)
    printf '%b' "$2" | $BL -q --json "$j" -o /dev/null examples/"$1" >/dev/null 2>&1 || true
    wrong=$(python3 -c 'import sys,json;c=json.load(open(sys.argv[1]))["check"];print(c["wrong"]+c["registers"]+c["unknown"])' "$j")
    kinds=$(python3 -c 'import sys,json;print(",".join(x["kind"] for x in json.load(open(sys.argv[1]))["findings"]))' "$j")
    rm -f "$j"
    ok=yes
    [ "$wrong" = 0 ] || ok="self-check off by $wrong bytes"
    case "$3" in
        none) [ -z "$kinds" ] || ok="expected nothing, got $kinds" ;;
        *) case ",$kinds," in *",$3,"*) : ;; *) ok="expected $3, got ${kinds:-nothing}" ;; esac ;;
    esac
    if [ "$ok" = yes ]; then pass=$((pass+1)); printf '  ok   %-16s %s\n' "$1" "$3"
    else fail=$((fail+1)); printf '  FAIL %-16s %s\n' "$1" "$ok"; fi
}
check heap_overflow  'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' heap-overflow
check use_after_free '\0001AAAAAAAA'                     use-after-free
check double_free    'xxxx'                             double-free
check stack_smash    'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' return-hijack
check format_string  '%p.%p.%p'                         format-string
check off_by_one     '\0377'                             heap-overflow
check array_index    '\0360'                             input-index
check crackme        'wrong'                            none
check int_overflow   '\0001\0000\0000\0020'                 integer-overflow
check safe           'normal input'                     none
check uninit_leak    'secretXX'                          memory-disclosure
check packet         'PKT1\0100AAAAAAAABBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' heap-overflow
# A 32-bit ELF must be refused up front with a clear message, not a crash.
elf32=$(mktemp)
printf '\177ELF\1\1\1\0\0\0\0\0\0\0\0\0\2\0\3\0' > "$elf32"
if $BL --no-html "$elf32" 2>&1 | grep -q '32-bit'; then
    pass=$((pass+1)); printf '  ok   %-16s %s\n' "reject-32bit" "clear error"
else
    fail=$((fail+1)); printf '  FAIL %-16s %s\n' "reject-32bit" "no clear 32-bit message"
fi
rm -f "$elf32"
# A corrupt x86-64 ELF (valid magic+class+machine, but not executable) must
# report an exec error, not silently fall back to recording /bin/sh.
corrupt=$(mktemp)
printf '\177ELF\2\1\1\0\0\0\0\0\0\0\0\0\2\0\76\0' > "$corrupt"
chmod +x "$corrupt"  # executable but not a valid format: the case that used to run /bin/sh
if out=$($BL --no-html "$corrupt" 2>&1); then rec=yes; else rec=no; fi
if [ "$rec" = no ] && printf '%s' "$out" | grep -qi 'format error'; then
    pass=$((pass+1)); printf '  ok   %-16s %s\n' "reject-corrupt" "exec error, not /bin/sh"
else
    fail=$((fail+1)); printf '  FAIL %-16s %s\n' "reject-corrupt" "silently ran something: ${out:-ok-exit}"
fi
rm -f "$corrupt"

echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
