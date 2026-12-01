<p align="center"><img src="assets/brand/llmulator-wordmark.png" alt="LLMulator" width="520"></p>

# LLMulator

**Turn existing games into games you can rewrite.**

LLMulator is an experimental natural-language game engineering environment. Its long-term goal is to let players transform their own ROMs: change rules, mechanics, graphics and content, then extend games into evolving adventures.

## Design

The agent understands and proposes modifications; an established emulator executes the game. An immutable original ROM, a persistent editing history, and a game-specific adapter keep each change reproducible and reversible.

```text
ROM -> isolated analysis session -> semantic game map
       -> proposed change -> patch/build -> emulator -> tests
                                      -> versioned modification
```

## First research target

John Madden Football (1990), Sega Genesis / Mega Drive, USA/Europe retail image. The first experiment is to ingest a user-supplied ROM into an isolated process, validate its identity, recover its executable structure, and progressively reconstruct documented routines. See [session findings](research/madden-1990/SESSION.md).

This is **not a finished emulator or a completed decompilation**. Source recovery must distinguish instructions, data, graphics, sound and unresolved control flow. A plausible disassembly is not proof of equivalent game behavior.

## Reproducible local analysis

```sh
python tools/inspect_genesis.py "/path/to/your/John Madden Football.zip" --out local-analysis/madden
```

The included dependency-free decoder traces a small verified instruction subset and stops at unknown opcodes. A complete M68000 decoder is the next milestone. No ROM or generated proprietary asset is included. Bring your own lawful copy; don't commit ROMs or full extracted game contents.

## Roadmap

1. ROM identity, entry points, memory map and initial disassembly.
2. Routine recovery, emulator execution and deterministic replay.
3. One tested natural-language modification with rollback.
4. Additional game adapters and persistent content extensions.

## Branding

The approved [standalone icon](assets/brand/llmulator-icon.webp) is the original uploaded artwork. The [wordmark](assets/brand/llmulator-wordmark.png) is the approved corrected version with the extra character removed. Both assets preserve their transparent backgrounds.
