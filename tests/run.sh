#!/bin/sh
# End to end: each example must raise the finding it is named for, the safe one
# must raise nothing, and every run must match the real process byte for byte.
set -eu
cd "$(dirname "$0")/.."
BL=./bloodline
pass=0 fail=0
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
check use_after_free '\x01AAAAAAAA'                     use-after-free
check double_free    'xxxx'                             double-free
check stack_smash    'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' return-hijack
check format_string  '%p.%p.%p'                         format-string
check off_by_one     '\xff'                             heap-overflow
check array_index    '\xf0'                             input-index
check crackme        'wrong'                            none
check int_overflow   '\x01\x00\x00\x10'                 integer-overflow
check safe           'normal input'                     none
check packet         'PKT1\x40AAAAAAAABBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' heap-overflow
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
