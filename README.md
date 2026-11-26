# ror13-api-triage

Small C tool for looking up known ROR13 constants in an asm dump. Give it a text listing and it'll point out likely WinAPI names.

## Quick run

On macOS or Linux, grab a C compiler and `make`.

```sh
make
./ror13-triage examples/demo.txt
```

```text
2:20  0x7C0DFCAA  candidate: kernel32.dll!GetProcAddress
3:20  0xEC0E4E8E  candidate: kernel32.dll!LoadLibraryA
4:20  0x91AFCA54  candidate: kernel32.dll!VirtualAlloc
5:20  0x0753A4FC  candidate: kernel32.dll!LoadLibraryExA
```

That's `line:column`, the hash, and the name to check. The demo is a made-up listing. It includes `0x` and `h` hex syntax plus a signed operand.

## Using it on a dump

Export a UTF-8 listing from your disassembler and pass it in. The scanner skips comments that start with `;`, `//`, or `#`. Use `-` for stdin and `--json` if you want to pipe the hits into something else.

```sh
./ror13-triage --json - < examples/demo.txt
```

The table has six `kernel32.dll` hashes. ROR13 means rotate right by 13 bits. Hash schemes can differ in what they feed into that rotation. A hit is a lead, so check the operand in the disassembler before naming it. [ThreatSpike write-up](https://www.threatspike.com/blog/reflective-dll-injection-in-the-wild/)

Run `make test` for the CLI checks.
