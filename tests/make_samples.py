#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate tiny, fully synthetic test artifacts for the format parsers.

No real app is copied here: every byte is fabricated so the fixtures are
redistributable and the expected numbers are obvious.
"""
import json, os, struct, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "samples")


def _fake_dex(n_classes, n_methods, n_strings):
    """A dex file whose header counts are real values (no code behind them)."""
    h = bytearray(0x70)
    h[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", h, 32, 0x70)          # file_size
    struct.pack_into("<I", h, 36, 0x70)          # header_size
    struct.pack_into("<I", h, 40, 0x12345678)    # endian_tag
    struct.pack_into("<I", h, 56, n_strings)     # string_ids_size
    struct.pack_into("<I", h, 64, 5)             # type_ids_size
    struct.pack_into("<I", h, 88, n_methods)     # method_ids_size
    struct.pack_into("<I", h, 96, n_classes)     # class_defs_size
    return bytes(h) + b"\x00" * 64


def make_apk(path):
    """Minimal APK-shaped zip: binary manifest, 2 dex, v2-style META-INF, one ABI."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 60)
        z.writestr("classes.dex", _fake_dex(3, 20, 40))
        z.writestr("classes2.dex", _fake_dex(1, 5, 10))
        z.writestr("META-INF/CERT.RSA", b"\x30\x82" + b"\x00" * 40)
        z.writestr("META-INF/CERT.SF", b"Signature-Version: 1.0\r\n")
        z.writestr("resources.arsc", b"\x02\x00\x0c\x00" + b"\x00" * 32)
        z.writestr("res/layout/activity_main.xml", b"\x03\x00" + b"\x00" * 20)
        z.writestr("lib/arm64-v8a/libfoo.so", b"\x7fELF" + b"\x00" * 60)


def make_asar(path):
    """Real Electron ASAR layout: [u32=4][u32 S1][u32 S2][u32 S3][json][data], S2=S1-4, S3=S2-4."""
    header = {"files": {
        "index.js": {"size": 12, "offset": "0",
                     "integrity": {"algorithm": "SHA256", "hash": "a" * 64,
                                   "blockSize": 4194304, "blocks": ["a" * 64]}},
        "README.md": {"size": 5, "offset": "12", "unpacked": True},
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


def _axml_pool(strs):
    """UTF-16 string pool chunk (no styles)."""
    data, offs = b"", []
    for s in strs:
        offs.append(len(data))
        data += struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\x00\x00"
    hsize = 28
    sstart = hsize + 4 * len(strs)
    size = sstart + len(data)
    hdr = struct.pack("<HHIIIIII", 1, hsize, size, len(strs), 0, 0, sstart, 0)
    return hdr + b"".join(struct.pack("<I", o) for o in offs) + data


def _axml_elem(name_i, attrs):
    """RES_XML_START_ELEMENT with attributes [(name_i, raw_i, dtype, data)]."""
    n = len(attrs)
    size = 16 + 20 + 20 * n
    hdr = struct.pack("<HHIII", 0x102, 16, size, 1, 0xFFFFFFFF)
    ext = struct.pack("<IIHHHHHH", 0xFFFFFFFF, name_i, 20, 20, n, 0, 0, 0)
    body = b""
    for (ni, raw, dt, dv) in attrs:
        body += struct.pack("<IIIHBBI", 0xFFFFFFFF, ni, raw, 8, 0, dt, dv)
    return hdr + ext + body


def make_apk_axml(path):
    """APK whose AndroidManifest.xml is a real binary AXML document."""
    strs = ["manifest", "package", "com.test.app", "versionName", "1.0",
            "uses-sdk", "minSdkVersion", "targetSdkVersion",
            "uses-permission", "name", "android.permission.INTERNET"]
    ix = {s: i for i, s in enumerate(strs)}
    pkg = ix["com.test.app"]
    ver = ix["1.0"]
    body = (_axml_pool(strs)
            + _axml_elem(ix["manifest"], [(ix["package"], pkg, 0x03, pkg),
                                          (ix["versionName"], ver, 0x03, ver)])
            + _axml_elem(ix["uses-sdk"], [(ix["minSdkVersion"], 0xFFFFFFFF, 0x10, 21),
                                          (ix["targetSdkVersion"], 0xFFFFFFFF, 0x10, 33)])
            + _axml_elem(ix["uses-permission"],
                         [(ix["name"], ix["android.permission.INTERNET"], 0x03,
                           ix["android.permission.INTERNET"])]))
    axml = struct.pack("<HHI", 3, 8, 8 + len(body)) + body
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", axml)
        z.writestr("classes.dex", _fake_dex(1, 2, 5))
        z.writestr("META-INF/CERT.RSA", b"\x30\x82" + b"\x00" * 40)
    return len(axml)


def make_wasm_imports(path):
    """Module importing one function from 'env' and exporting one of its own."""
    b = bytes([
        0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00,                             # type
        0x02, 0x0B, 0x01, 0x03, 0x65, 0x6E, 0x76, 0x03, 0x61, 0x64, 0x64, 0x00, 0x00,  # import env.add
        0x03, 0x02, 0x01, 0x00,                                        # function
        0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,                      # export "f"
        0x0A, 0x04, 0x01, 0x02, 0x00, 0x0B,                            # code
    ])
    with open(path, "wb") as f:
        f.write(b)
    return len(b)


def make_apk_signed(path):
    """Same APK, but with a synthetic APK Signing Block carrying a v2 pair id."""
    make_apk_axml(path)
    with open(path, "rb") as f:
        data = bytearray(f.read())
    eocd = data.rfind(b"PK\x05\x06")
    cd_off = struct.unpack_from("<I", data, eocd + 16)[0]
    value = b"\x00" * 8
    pair = struct.pack("<Q", 4 + len(value)) + struct.pack("<I", 0x7109871A) + value
    total = 8 + len(pair) + 8 + 16
    block = (struct.pack("<Q", total - 8) + pair
             + struct.pack("<Q", total - 8) + b"APK Sig Block 42")
    new = data[:cd_off] + block + data[cd_off:]
    struct.pack_into("<I", new, eocd + len(block) + 16, cd_off + len(block))
    with open(path, "wb") as f:
        f.write(new)
    return len(block)


def make_macho_signed(path):
    """Same image plus LC_CODE_SIGNATURE -> SuperBlob -> CS_ENTITLEMENTS plist."""
    name = b"/usr/lib/libSystem.B.dylib\x00"
    pad = (8 - (24 + len(name)) % 8) % 8
    csize = 24 + len(name) + pad
    dylib = struct.pack("<IIIIII", 0xC, csize, 24, 0, 0x10000, 0x10000) + name + b"\x00" * pad
    sizeofcmds = 72 + csize + 24 + 16
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 4, sizeofcmds, 0x00200085, 0)
    seg = struct.pack("<II16sQQQQiiII", 0x19, 72, b"__TEXT".ljust(16, b"\x00"),
                      0x100000000, 0x1000, 0, 0x1000, 7, 5, 0, 0)
    load_end = 32 + sizeofcmds
    strtab = b"\x00_main\x00"
    symtab_cmd = struct.pack("<IIIIII", 0x2, 24, load_end + len(strtab), 1,
                             load_end, len(strtab))
    nlist = struct.pack("<IBBHQ", 1, 0x0F, 1, 0, 0x100000F00)
    ent = (b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>'
           b'<key>get-task-allow</key><true/>'
           b'<key>com.apple.security.cs.allow-jit</key><true/>'
           b'</dict></plist>')
    ent_blob = struct.pack(">II", 0xFADE7171, 8 + len(ent)) + ent
    superblob = (struct.pack(">III", 0xFADE0CC0, 12 + 8 + len(ent_blob), 1)
                 + struct.pack(">II", 5, 20) + ent_blob)
    dataoff = load_end + len(strtab) + 16
    cs_cmd = struct.pack("<IIII", 0x1D, 16, dataoff, len(superblob))
    with open(path, "wb") as f:
        f.write(hdr + seg + dylib + symtab_cmd + cs_cmd + strtab + nlist + superblob)
    return len(superblob)


def main():
    os.makedirs(OUT, exist_ok=True)
    make_apk(os.path.join(OUT, "sample.apk"))
    n = make_asar(os.path.join(OUT, "sample.asar"))
    make_macho(os.path.join(OUT, "sample_macho"))
    nw = make_wasm(os.path.join(OUT, "sample.wasm"))
    nk = make_wasm_truncated(os.path.join(OUT, "sample.wasm"),
                             os.path.join(OUT, "sample_wasm_truncated"))
    na = make_apk_axml(os.path.join(OUT, "sample_axml.apk"))
    ni = make_wasm_imports(os.path.join(OUT, "sample_wasm_imports.wasm"))
    ns = make_apk_signed(os.path.join(OUT, "sample_axml_signed.apk"))
    nm = make_macho_signed(os.path.join(OUT, "sample_macho_signed"))
    print("samples ->", OUT)
    print("files: apk(2), asar, macho, wasm(3: plain/truncated/imports) "
          "asar_json=%d wasm=%d trunc=%d axml=%d imports=%d"
          % (n, nw, nk, na, ni))


if __name__ == "__main__":
    main()
