#!/usr/bin/env python3
"""Isolated, local-only Genesis static analysis. Requires Ghidra and Capstone."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from inspect_genesis import load, inspect

ROOT = Path(__file__).resolve().parents[1]
LANGUAGE = "68000:BE:32:default"


def write_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_rows(path):
    with path.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def validate_image(data, name):
    identity = inspect(data, name)
    if not identity["checksum_matches"]:
        raise ValueError("ROM checksum mismatch")
    if identity["rom_start"] != 0 or identity["rom_end"] != len(data) - 1:
        raise ValueError("Only flat ROMs with matching header bounds are supported")
    if len(data) > 0x400000 or len(data) < 0x202:
        raise ValueError("Only flat Genesis ROMs up to 4 MiB are supported")
    if not (0x200 <= identity["reset"] < len(data) and identity["reset"] % 2 == 0):
        raise ValueError("Reset vector outside aligned ROM code range")
    return identity


def verify_export(data, directory, decode):
    """Byte and boundary audit. Independent decoder returns an instruction length or None.

    Agreement is not evidence of reachability or semantic equivalence.
    """
    meta = json.loads((directory / "export.json").read_text(encoding="utf-8"))
    if meta["language"] != LANGUAGE or not meta["complete"]:
        raise ValueError("Incomplete or wrong-language Ghidra export")
    occupied = set()
    accepted = []
    rejected = []
    all_rows = list(read_rows(directory / "instructions.jsonl"))
    for row in all_rows:
        pc = row["address"]
        raw = bytes.fromhex(row["bytes"])
        if pc < 0x200 or pc % 2 or len(raw) < 2 or len(raw) % 2 or pc + len(raw) > len(data):
            raise ValueError(f"Invalid exported instruction range at {pc:#x}")
        if raw != data[pc:pc + len(raw)]:
            raise ValueError(f"Instruction bytes differ from input ROM at {pc:#x}")
        addresses = set(range(pc, pc + len(raw)))
        if addresses & occupied:
            raise ValueError(f"Overlapping exported instructions at {pc:#x}")
        occupied.update(addresses)
        if decode(data[pc:pc + 22], pc) != len(raw):
            rejected.append(dict(row, reason="68000 decoder length/validity disagreement"))
        else:
            accepted.append(row)
    if len(all_rows) != meta["instructions"]:
        raise ValueError("Instruction count differs from export manifest")
    if not accepted:
        raise ValueError("No instruction candidates passed independent decoding")
    entries = {row["address"] for row in accepted}
    unresolved = []
    for row in accepted:
        for target in row["flows"] + ([row["fallthrough"]] if row.get("fallthrough") is not None else []):
            if target not in entries:
                unresolved.append({"from": row["address"], "target": target, "reason": "no independently accepted target"})
        if row["computed"]:
            unresolved.append({"from": row["address"], "target": None, "reason": "computed flow requires further proof"})
    functions = list(read_rows(directory / "functions.jsonl"))
    if len(functions) != meta["functions"]:
        raise ValueError("Function count differs from export manifest")
    for name, rows in [("accepted-instructions", accepted), ("rejected-instructions", rejected), ("unresolved-edges", unresolved)]:
        with (directory / (name + ".jsonl")).open("w", encoding="utf-8") as out:
            for row in rows:
                out.write(json.dumps(row, sort_keys=True) + "\n")
    return {
        "instruction_candidates": len(all_rows),
        "decoder_agreement": len(accepted),
        "decoder_disagreements": len(rejected),
        "accepted_bytes": sum(len(bytes.fromhex(r["bytes"])) for r in accepted),
        "unclassified_payload_bytes": len(data) - 0x200 - sum(len(bytes.fromhex(r["bytes"])) for r in accepted),
        "unresolved_edges": len(unresolved),
        "function_candidates": len(functions),
        "decompiled_candidates": sum(r["status"] == "decompiled" for r in functions),
        "reset_decoded": int.from_bytes(data[4:8], "big") in entries,
        "ghidra_version": meta["ghidra_version"],
        "semantic_equivalence_verified": False,
        "runtime_verified": False,
        "full_decompilation_verified": False,
    }


def analyze(source, session, ghidra_home, timeout, decompile_limit, per_function_timeout):
    data, name = load(source)
    identity = validate_image(data, name)
    # Resolve and reject existing output rather than accidentally mixing sessions.
    session = session.resolve()
    session.mkdir(parents=True, exist_ok=False)
    manifest = {"status": "ingested", "sha256": identity["sha256"], "language": LANGUAGE,
                "decompile_limit": decompile_limit, "per_function_timeout": per_function_timeout,
                "timeout": timeout, "input_name": name, "runtime_verified": False}
    write_json(session / "identity.json", identity)
    write_json(session / "session.json", manifest)
    rom = session / "rom.bin"
    rom.write_bytes(data)
    rom.chmod(0o444)
    try:
        import capstone
        decoder = capstone.Cs(capstone.CS_ARCH_M68K, capstone.CS_MODE_BIG_ENDIAN | capstone.CS_MODE_M68K_000)
        def decode(raw, pc):
            insn = next(decoder.disasm(raw, pc, count=1), None)
            return insn.size if insn and insn.id != 0 and insn.mnemonic not in ("dc.w", ".word") else None

        headless = ghidra_home.resolve() / "support" / "analyzeHeadless"
        if not headless.is_file():
            raise FileNotFoundError(f"Ghidra headless executable missing: {headless}")
        project = session / "project"
        project.mkdir()
        export = session / "export"
        export.mkdir()
        cmd = [str(headless), str(project), "rom-analysis", "-import", str(rom),
               "-loader", "BinaryLoader", "-loader-baseAddr", "0x0",
               "-processor", LANGUAGE, "-cspec", "default",
               "-scriptPath", str(ROOT / "ghidra"),
               "-preScript", "GenesisSeed.java",
               "-postScript", "GenesisExport.java", str(export), str(decompile_limit), str(per_function_timeout),
               "-analysisTimeoutPerFile", str(max(1, timeout // 2)),
               "-log", str(session / "ghidra.log"), "-scriptlog", str(session / "scripts.log")]
        manifest.update(status="running", command=cmd, capstone_version=capstone.__version__)
        write_json(session / "session.json", manifest)
        with (session / "headless.log").open("wb") as log:
            subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, timeout=timeout, check=True)
        if hashlib.sha256(rom.read_bytes()).hexdigest() != identity["sha256"]:
            raise ValueError("Immutable reference ROM changed during analysis")
        report = verify_export(data, export, decode)
        if not report["reset_decoded"]:
            raise ValueError("Reset entry failed independent instruction check")
        write_json(session / "report.json", report)
        manifest.update(status="static_candidates_exported", report=report)
    except Exception as exc:
        manifest.update(status="failed", error=f"{type(exc).__name__}: {exc}")
        raise
    finally:
        write_json(session / "session.json", manifest)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rom", type=Path)
    parser.add_argument("--session", required=True, type=Path, help="New local output directory")
    parser.add_argument("--ghidra-home", type=Path, default=os.environ.get("GHIDRA_HOME"))
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--decompile-limit", type=int, default=200, help="0 exports instructions/functions only")
    parser.add_argument("--per-function-timeout", type=int, default=15)
    args = parser.parse_args()
    if args.ghidra_home is None:
        parser.error("Set GHIDRA_HOME or --ghidra-home")
    if args.timeout < 2 or args.decompile_limit < 0 or args.per_function_timeout < 1:
        parser.error("Invalid analysis limits")
    try:
        report = analyze(args.rom, args.session, args.ghidra_home, args.timeout,
                         args.decompile_limit, args.per_function_timeout)
    except Exception as exc:
        print(f"Analysis failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
