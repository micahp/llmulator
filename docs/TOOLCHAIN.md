# Genesis static analysis toolchain

## Install and run (Linux/macOS; Windows via WSL)

Install Java 21 and extract Ghidra 12.0.4 from the official release:
https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.0.4_build

Verify the release SHA-256 before extracting:
c3b458661d69e26e203d739c0c82d143cc8a4a29d9e571f099c2cf4bda62a120

From the repository root:

    python -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements-analysis.txt
    export GHIDRA_HOME=/absolute/path/to/ghidra_12.0.4_PUBLIC
    python tools/analyze_rom.py "/path/to/John Madden Football.zip" --session local-analysis/madden-001

The session must not already exist. For another attempt choose another directory.
The loader reads the whole ROM, validates its Genesis header, checksum and bounds, and writes
a read-only reference copy. Outputs stay local; do not commit any generated game data.

## Pipeline

1. Validate and fingerprint the immutable ROM.
2. Start a fresh Ghidra project using BinaryLoader, big-endian 68k at address zero.
3. Mark vector/header memory non-executable, map cartridge payload and select hardware windows, seed aligned in-ROM exception vectors.
4. Run automatic analysis and export instruction bytes, flow/fallthrough, references and function candidates.
5. Use Ghidra's decompiler to export bounded C-like pseudocode candidates.
6. Independently compare every exported instruction's bytes with the ROM and check its instruction length with Capstone in original 68000 mode. Reject disagreements; record computed and unaccepted flow targets.
7. Write a session manifest, coverage report and logs. Never label static candidates proven code.

## Outputs

- identity.json: input hash, bounds, checksum, vectors.
- session.json: tool settings, command, status or failure.
- project/: local Ghidra project for iterative manual/agent analysis.
- export/instructions.jsonl and functions.jsonl: raw Ghidra candidates.
- export/accepted-instructions.jsonl and rejected-instructions.jsonl: byte and decoder checks.
- export/unresolved-edges.jsonl: computed or unresolved flows.
- report.json: instruction and byte counts, unknown bytes, function/decompilation counts.
- headless.log, ghidra.log, scripts.log: diagnostics.

Default pseudocode limit is 200 function attempts, 15 seconds per function, 30 minutes total.
Use --decompile-limit 0 for instruction-only recovery; raise limits for deeper passes.

## Limits and gates

Ghidra 12.0.4 uses a 68040 language for its default 68k processor; it does not expose an
original 68000-only language. Capstone's 68000 mode checks instruction validity and size,
not semantic agreement. No recovered C is claimed recompilable. Ghidra can misclassify
embedded data or miss indirect calls. The work RAM sign-extension block is an annotation
alias, not a modeled device. Unknown bytes are not necessarily data. No Z80 extraction,
bank switching, SRAM or hardware emulation, matching assembly, patching, or live emulator
integration is implemented here. Autoanalysis completion is not guaranteed by export completion.
Future runtime traces should establish executed code and resolve indirect branches.

## Verification

    python -m unittest discover -s tests -v

The GitHub Actions workflow downloads the pinned Ghidra archive, verifies its SHA-256,
installs Capstone, generates an original synthetic Genesis cartridge and runs the actual
headless pipeline. It checks known call/return instruction addresses, flow target and at
least one successful decompile. It never uses the proprietary Madden ROM. A synthetic pass
does not establish Madden correctness; run the local command above with the supplied ROM.

Ghidra headless documentation:
https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.4_build/Ghidra/RuntimeScripts/support/analyzeHeadlessREADME.md
