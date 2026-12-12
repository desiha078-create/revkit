#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate tiny, fully synthetic test artifacts for the format parsers.

No real app is copied here: every byte is fabricated so the fixtures are
redistributable and the expected numbers are obvious.
"""
import json, os, struct, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "samples")


def make_apk(path):
    """Minimal APK-shaped zip: binary manifest, 2 dex, v2-style META-INF, one ABI."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 60)
        z.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 200)
        z.writestr("classes2.dex", b"dex\n035\x00" + b"\x00" * 100)
        z.writestr("META-INF/CERT.RSA", b"\x30\x82" + b"\x00" * 40)
        z.writestr("META-INF/CERT.SF", b"Signature-Version: 1.0\r\n")
        z.writestr("resources.arsc", b"\x02\x00\x0c\x00" + b"\x00" * 32)
        z.writestr("res/layout/activity_main.xml", b"\x03\x00" + b"\x00" * 20)
        z.writestr("lib/arm64-v8a/libfoo.so", b"\x7fELF" + b"\x00" * 60)


def make_asar(path):
    """Real Electron ASAR layout: [u32=4][u32 S1][u32 S2][u32 S3][json][data], S2=S1-4, S3=S2-4."""
    header = {"files": {
        "index.js": {"size": 12, "offset": "0"},
        "README.md": {"size": 5, "offset": "12"},
    }}
    jb = json.dumps(header, separators=(",", ":")).encode("utf-8")
    s3 = len(jb)
    s2 = s3 + 4
    s1 = s2 + 4
    blob = struct.pack("<IIII", 4, s1, s2, s3) + jb
    with open(path, "wb") as f:
        f.write(blob)
        f.write(b"console.log\n")
        f.write(b"hello")
    assert len(blob) == 8 + s1, (len(blob), 8 + s1)
    return s3


def make_macho(path):
    """Thin arm64 MH_EXECUTE: __TEXT segment, LC_LOAD_DYLIB, and LC_SYMTAB with one symbol."""
    name = b"/usr/lib/libSystem.B.dylib\x00"
    pad = (8 - (24 + len(name)) % 8) % 8
    csize = 24 + len(name) + pad
    dylib = struct.pack("<IIIIII", 0xC, csize, 24, 0, 0x10000, 0x10000) + name + b"\x00" * pad
    sizeofcmds = 72 + csize + 24
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 3, sizeofcmds, 0x00200085, 0)
    seg = struct.pack("<II16sQQQQiiII", 0x19, 72, b"__TEXT".ljust(16, b"\x00"),
                      0x100000000, 0x1000, 0, 0x1000, 7, 5, 0, 0)
    load_end = 32 + sizeofcmds
    strtab = b"\x00_main\x00"
    symtab_cmd = struct.pack("<IIIIII", 0x2, 24, load_end + len(strtab), 1,
                             load_end, len(strtab))
    nlist = struct.pack("<IBBHQ", 1, 0x0F, 1, 0, 0x100000F00)
    with open(path, "wb") as f:
        f.write(hdr + seg + dylib + symtab_cmd + strtab + nlist + b"\x00" * 16)
    return sizeofcmds


def make_wasm(path):
    """Tiny module: type + function + export + code + a custom 'name' section."""
    b = bytes([
        0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,       # magic + version 1
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00,                   # type: [] -> []
        0x03, 0x02, 0x01, 0x00,                             # function: 1 func of type 0
        0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,             # export "f" func 0
        0x0A, 0x04, 0x01, 0x02, 0x00, 0x0B,                   # code: 1 body, 0 locals, end
        0x00, 0x05, 0x04, 0x6E, 0x61, 0x6D, 0x65,             # custom section "name"
    ])
    with open(path, "wb") as f:
        f.write(b)
    return len(b)


def make_wasm_truncated(src, dst, keep=27):
    """Cut inside the code section so its declared size no longer fits."""
    with open(src, "rb") as f:
        b = f.read()
    with open(dst, "wb") as f:
        f.write(b[:keep])
    return keep


def main():
    os.makedirs(OUT, exist_ok=True)
    make_apk(os.path.join(OUT, "sample.apk"))
    n = make_asar(os.path.join(OUT, "sample.asar"))
    make_macho(os.path.join(OUT, "sample_macho"))
    nw = make_wasm(os.path.join(OUT, "sample.wasm"))
    nk = make_wasm_truncated(os.path.join(OUT, "sample.wasm"),
                             os.path.join(OUT, "sample_wasm_truncated"))
    print("samples ->", OUT)
    print("files: sample.apk, sample.asar (json=%d), sample_macho, "
          "sample.wasm (%d), sample_wasm_truncated (%d)" % (n, nw, nk))


if __name__ == "__main__":
    main()
