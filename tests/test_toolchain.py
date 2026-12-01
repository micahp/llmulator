import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from analyze_rom import LANGUAGE, validate_image, verify_export, analyze


def fixture():
    """Original synthetic ROM, not an EA game: MOVEQ, BSR, RTS, subroutine."""
    rom = bytearray(0x400)
    struct.pack_into(">II", rom, 0, 0xfffff8, 0x200)
    rom[0x100:0x104] = b"SEGA"
    struct.pack_into(">IIII", rom, 0x1a0, 0, len(rom)-1, 0xff0000, 0xffffff)
    rom[0x200:0x20e] = bytes.fromhex("700161064e754e714e7170024e75")
    checksum = sum(x[0] for x in struct.iter_unpack(">H", rom[0x200:])) & 0xffff
    struct.pack_into(">H", rom, 0x18e, checksum)
    return bytes(rom)


class ToolchainTests(unittest.TestCase):
    def test_identity_and_checksum(self):
        rom = fixture()
        self.assertEqual(validate_image(rom, "fixture")["reset"], 0x200)
        bad = bytearray(rom)
        bad[-1] = 1
        with self.assertRaisesRegex(ValueError, "checksum"):
            validate_image(bytes(bad), "bad")

    def test_export_audit(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            meta = dict(language=LANGUAGE, complete=True, instructions=2, functions=1, ghidra_version="fixture")
            (p / "export.json").write_text(json.dumps(meta))
            rows = [
                dict(address=0x200, bytes="7001", flows=[], fallthrough=0x202, computed=False),
                dict(address=0x202, bytes="6106", flows=[0x20a], fallthrough=0x204, computed=False),
            ]
            (p / "instructions.jsonl").write_text("\n".join(map(json.dumps, rows)))
            (p / "functions.jsonl").write_text(json.dumps(dict(status="decompiled")))
            report = verify_export(fixture(), p, lambda raw, pc: 2 if pc == 0x200 else None)
            self.assertEqual(report["decoder_agreement"], 1)
            self.assertEqual(report["decoder_disagreements"], 1)
            self.assertEqual(report["unresolved_edges"], 1)
            self.assertTrue(report["reset_decoded"])
            self.assertFalse(report["full_decompilation_verified"])
            rows[1]["bytes"] = "ffff"
            (p / "instructions.jsonl").write_text("\n".join(map(json.dumps, rows)))
            with self.assertRaisesRegex(ValueError, "differ"):
                verify_export(fixture(), p, lambda raw, pc: 2)

    def test_fresh_session_gate(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "fixture.bin").write_bytes(fixture())
            with self.assertRaises(FileExistsError):
                analyze(p / "fixture.bin", p, p, 10, 1, 1)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--write-fixture":
        Path(sys.argv[2]).write_bytes(fixture())
    else:
        unittest.main()
