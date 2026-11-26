#!/bin/sh
set -eu

bin=$1
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

"$bin" examples/demo.txt > "$scratch/demo"
diff -u - "$scratch/demo" <<'EXPECTED'
2:20  0x7C0DFCAA  candidate: kernel32.dll!GetProcAddress
3:20  0xEC0E4E8E  candidate: kernel32.dll!LoadLibraryA
4:20  0x91AFCA54  candidate: kernel32.dll!VirtualAlloc
5:20  0x0753A4FC  candidate: kernel32.dll!LoadLibraryExA
EXPECTED

printf '\n  push $0X7946c61b\n' | "$bin" --json - > "$scratch/json"
diff -u - "$scratch/json" <<'EXPECTED'
[
  {"line": 2, "column": 9, "literal": "0X7946c61b", "hash": "0x7946C61B", "candidate": "kernel32.dll!VirtualProtect"}
]
EXPECTED

printf '\357\273\277dd 0D3324904h, 0x7C0DFCAA\n' | "$bin" - > "$scratch/multiple"
diff -u - "$scratch/multiple" <<'EXPECTED'
1:4  0xD3324904  candidate: kernel32.dll!GetModuleHandleA
1:16  0x7C0DFCAA  candidate: kernel32.dll!GetProcAddress
EXPECTED

"$bin" --json - > "$scratch/empty" <<'LISTING'
; 0x7c0dfcaa
nop # 0x7c0dfcaa
nop // 0x7c0dfcaa
label_0x7c0dfcaa 0x7c0dfcaa_offset sub.0x7c0dfcaa
0x7c0dfcaa0 17C0DFCAAh -0xec0e4e8e 0xdeadbeef
LISTING
printf '[]\n' | diff -u - "$scratch/empty"

status=0
"$bin" "$scratch/missing" > "$scratch/out" 2> "$scratch/err" || status=$?
test "$status" -eq 2
test ! -s "$scratch/out"
grep -Fq 'missing' "$scratch/err"

printf 'CLI checks passed\n'
