#!/usr/bin/env python3
"""Read a local Genesis ROM into memory; validate header and trace a limited M68K subset."""
import argparse, hashlib, json, struct, zipfile
from pathlib import Path


def load(path):
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            candidates = [i for i in z.infolist() if not i.is_dir() and Path(i.filename).suffix.lower() in {'.md', '.bin', '.gen'}]
            if len(candidates) != 1:
                raise ValueError('Expected exactly one Genesis ROM in archive')
            if candidates[0].file_size > 32 * 1024 * 1024:
                raise ValueError('ROM exceeds analysis limit')
            return z.read(candidates[0]), candidates[0].filename
    if path.stat().st_size > 32 * 1024 * 1024:
        raise ValueError('ROM exceeds analysis limit')
    return path.read_bytes(), path.name


def inspect(b, name):
    if len(b) < 0x200 or len(b) % 2 or not b[0x100:0x104] == b'SEGA':
        raise ValueError('Not a supported linear big-endian Genesis ROM')
    u16 = lambda a: struct.unpack_from('>H', b, a)[0]
    u32 = lambda a: struct.unpack_from('>I', b, a)[0]
    text = lambda a, e: b[a:e].decode('ascii', errors='replace').strip()
    vectors = [u32(i * 4) for i in range(64)]
    checksum = sum(v[0] for v in struct.iter_unpack('>H', b[0x200:])) & 0xffff
    return dict(name=name, size=len(b), sha256=hashlib.sha256(b).hexdigest(), sha1=hashlib.sha1(b).hexdigest(), console=text(0x100,0x110), copyright=text(0x110,0x120), domestic_title=text(0x120,0x150), overseas_title=text(0x150,0x180), serial=text(0x180,0x18e), region=text(0x1f0,0x200), rom_start=u32(0x1a0), rom_end=u32(0x1a4), ram_start=u32(0x1a8), ram_end=u32(0x1ac), stack=vectors[0], reset=vectors[1], checksum_stored=u16(0x18e), checksum_computed=checksum, checksum_matches=checksum==u16(0x18e), vectors=vectors)


def trace(b, entry):
    """Small audited decoder: stop at unsupported instructions, never resync over data."""
    u16 = lambda a: struct.unpack_from('>H', b, a)[0]
    u32 = lambda a: struct.unpack_from('>I', b, a)[0]
    signed = lambda x, bits: x-(1<<bits) if x & (1<<(bits-1)) else x
    pending, seen, rows, unresolved = [entry], set(), [], []
    while pending and len(seen) < 10000:
        p = pending.pop()
        if p in seen or p < 0x200 or p+2 > len(b) or p%2: continue
        seen.add(p)
        w = u16(p); n=2; dest=[]; op=None
        if w in (0x4e73, 0x4e75): op = 'rte' if w==0x4e73 else 'rts'
        elif w in (0x4ab9,0x4a79) and p+6 <= len(b):
            n=6; op=f'tst.{"l" if w==0x4ab9 else "w"} ${u32(p+2):08x}'; dest=[p+n]
        elif w & 0xf000 == 0x6000:
            cond=(w>>8)&15; disp=w&255
            if disp==0:
                if p+4 > len(b): continue
                n=4; disp=signed(u16(p+2),16)
            else: disp=signed(disp,8)
            target=p+2+disp; names=['bra','bsr','bhi','bls','bcc','bcs','bne','beq','bvc','bvs','bpl','bmi','bge','blt','bgt','ble']; op=f'{names[cond]} ${target:06x}'; dest=[target] if cond==0 else [target,p+n]
        elif w & 0xf100 == 0x7000:
            op=f'moveq #{signed(w&255,8)},d{(w>>9)&7}'; dest=[p+n]
        elif w in (0x4eb9,0x4ef9) and p+6 <= len(b):
            n=6; target=u32(p+2); op=f'{"jsr" if w==0x4eb9 else "jmp"} ${target:08x}'; dest=[target,p+n] if w==0x4eb9 else [target]
        elif w==0x4e71: op='nop'; dest=[p+n]
        if op is None:
            unresolved.append({'address':p,'opcode':f'{w:04x}'}); continue
        rows.append({'address':p,'size':n,'instruction':op,'successors':dest})
        pending.extend(dest)
    return {'decoded':sorted(rows,key=lambda r:r['address']), 'unresolved':sorted(unresolved,key=lambda r:r['address'])}


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('rom',type=Path); p.add_argument('--out',required=True,type=Path); a=p.parse_args()
    b,name=load(a.rom); metadata=inspect(b,name)
    if not metadata['checksum_matches']: raise SystemExit('ROM checksum mismatch')
    a.out.mkdir(parents=True,exist_ok=True)
    (a.out/'identity.json').write_text(json.dumps(metadata,indent=2)+'\n')
    results={f'{e:06x}':trace(b,e) for e in sorted(set(metadata['vectors'][1:])) if 0x200<=e<len(b) and e%2==0}
    (a.out/'entry-traces.json').write_text(json.dumps(results,indent=2)+'\n')
    print(f"Loaded {len(b)} bytes into analysis memory; SHA-256 {metadata['sha256']}; checksum {metadata['checksum_computed']:04x} verified; {len(results)} candidate vector entry points")


if __name__=='__main__': main()
