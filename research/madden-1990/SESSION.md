# Madden 1990 — session 001 (2026-12-01)

## Observed identity

User-supplied archive contained one linear big-endian Genesis ROM named John Madden Football (USA, Europe).md. Loaded all 524,288 bytes into a fresh Python process. No ROM or extracted copyrighted assets are committed.

- Header: SEGA GENESIS; domestic title Football; overseas title DO NOT USE; copyright (C)T-50 1990.JUL; serial GM T-50016 -00; region U.
- SHA-256: e78cf8b93706706ac250e608fb8f8be01c67ff4348fcab3e8a68e770ccf2f5e6
- SHA-1: 10682f1763711b281542fcd5e192e1633809dc75
- Stored and computed checksum: 0x31A4 (match).
- ROM range: 0x000000–0x07FFFF. Header RAM range: 0xFF0000–0xFFFFFF. Initial stack: 0xFFFFF8. Reset vector: 0x000200.

## First static recovery

Four distinct aligned in-ROM candidate vector destinations: 0x200, 0xF5C2, 0x12BBE, 0x12BC0. Twelve instructions recovered by the narrow decoder; four unsupported boundaries. Two interrupt destinations contain RTE. The decoder stops at unsupported instructions instead of inventing alignment. Conditional paths are candidates, not runtime witnesses.

Reset-path pseudocode (partial; names inferred):

```text
read/test long at 0xA10008
if zero:
    read/test word at 0xA1000C
if last test is nonzero:
    goto 0x28C -> 0x2FA
else:
    goto 0x210  // unresolved initialization path
at 0x2FA:
    test word at 0xC00004
    call 0x7FE18  // body unresolved after first instruction
    jump 0x738A   // main entry candidate, not confirmed
```

Unsupported boundaries: 0x210 (4BFA), 0x738A (46FC), 0x12BC0 (2F38), 0x7FE1A (91C8). LLVM 19's M68K decoder failed on valid reset instructions and misdecoded DBcc; it is not a trustworthy full decoder here. Capstone installation was unavailable in the analysis environment.

## Acceptance criteria for full decompilation

1. Use a validated complete 68000 decoder and resolve direct and indirect control flow; distinguish data from code, including Z80 sound and graphics.
2. Recover named routines with cross-references, memory/hardware accesses and evidence. No unsupported opcode may be treated as proven code.
3. Reassemble and compare original bytes wherever claiming matching reconstruction.
4. Boot in an emulator and obtain deterministic traces; verify behavior and replay before claiming a modification works.

This session is an initial static analysis, not a full decompilation or execution. No emulator boot, gameplay, function equivalence or full source rebuild was verified.
