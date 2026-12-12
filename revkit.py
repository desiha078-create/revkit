#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""revkit - AI-native reverse engineering toolkit (pure stdlib, zero deps).

Every command prints one JSON object with schema revkit/1:
  {schema, tool, artifact, summary, observations, coverage, limitations, next_probes}
coverage is never silently "complete": if something was skipped or unsupported,
it is listed in coverage.missing and limitations.
"""
import sys, os, json, hashlib, struct, shutil, subprocess, argparse, zipfile, re

SCHEMA = "revkit/1"


def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]
def u64(b, o): return struct.unpack_from("<Q", b, o)[0]


def sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def kind_of(head, path):
    if head[:2] == b"MZ": return "pe"
    if head[:4] == b"\x7fELF": return "elf64" if head[4] == 2 else "elf32"
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"): return "macho64"
    if head[:4] == b"\xfe\xed\xfa\xce": return "macho32"
    if head[:4] == b"\xca\xfe\xba\xbe": return "macho-fat"
    if head[:4] == b"\x00asm": return "wasm"
    if len(head) >= 16:
        # Electron ASAR: nested Pickle header [4][S1][S2][S3] with S2=S1-4, S3=S2-4
        a, s1, s2, s3 = struct.unpack("<IIII", head[:16])
        if a == 4 and s1 == s2 + 4 and s2 == s3 + 4 and 0 < s3 <= (64 << 20):
            return "asar"
    if head[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(path) as z:
                names = z.namelist()
            if "AndroidManifest.xml" in names: return "apk"
            if "package.json" in names and any(n.startswith("node_modules") or n == "app.asar" for n in names): return "asar-app"
            return "zip"
        except Exception:
            return "zip(partial)"
    return "unknown"


def entropy(b):
    if not b: return 0.0
    from math import log2
    cnt = [0] * 256
    for x in b: cnt[x] += 1
    n = float(len(b))
    return round(-sum((c / n) * log2(c / n) for c in cnt if c), 3)


def envelope(tool, art, summary, obs, coverage, limits, probes):
    return {"schema": SCHEMA, "tool": tool, "artifact": art, "summary": summary,
            "observations": obs,
            "coverage": {"overall": coverage, "missing": []},
            "limitations": limits, "next_probes": probes}


def art_of(path):
    st = os.stat(path)
    with open(path, "rb") as f:
        head = f.read(4096)
    return {"path": os.path.abspath(path), "size": st.st_size,
            "sha256": sha256_file(path), "kind": kind_of(head, path)}, head


# ---------- PE import/export ----------
def _pe_meta(path):
    with open(path, "rb") as f:
        f.seek(0x3C); e = struct.unpack("<I", f.read(4))[0]
        f.seek(e); nt = f.read(24)
        if nt[:4] != b"PE\0\0":
            return None
        nsec, optsz = u16(nt, 6), u16(nt, 20)
        f.seek(e + 24); opt = f.read(optsz)
        if len(opt) < 2:
            return None
        pe32p = u16(opt, 0) == 0x20B
        dd = 112 if pe32p else 96
        secs = []
        f.seek(e + 24 + optsz)
        for _ in range(min(nsec, 96)):
            sh = f.read(40)
            if len(sh) < 40:
                break
            secs.append((u32(sh, 12), u32(sh, 8), u32(sh, 20), u32(sh, 16)))
    return {"e": e, "pe32p": pe32p, "opt": opt, "dd": dd, "secs": secs}


def _rva2off(secs, rva):
    for va, vsize, raw, rawsize in secs:
        if va <= rva < va + max(vsize, rawsize):
            return raw + (rva - va)
    return None


def pe_imports(path, limit_dll=48, limit_fn=64):
    """Walk IMAGE_IMPORT_DESCRIPTOR + thunks. Returns (observations, limitations, missing)."""
    meta = _pe_meta(path)
    if not meta:
        return [], ["pe headers unreadable"], ["imports"]
    opt, secs = meta["opt"], meta["secs"]
    imp_rva = u32(opt, meta["dd"] + 8)
    out, lim, miss = [], [], []
    with open(path, "rb") as f:
        data = f.read()
    def cstr(off, n=256):
        if off is None or off >= len(data):
            return "?"
        end = data.find(b"\0", off, off + n)
        return data[off:end if end > 0 else off + n].decode("latin1", "replace")
    if not imp_rva:
        return [], ["no import directory (statically linked or packed)"], ["imports"]
    base = _rva2off(secs, imp_rva)
    if base is None:
        return [], ["import directory RVA is not mapped by any section"], ["imports"]
    step = 8 if meta["pe32p"] else 4
    i = 0
    while i < limit_dll:
        d = data[base + i * 20: base + i * 20 + 20]
        if len(d) < 20 or d == b"\0" * 20:
            break
        name_rva, oft, ft = u32(d, 12), u32(d, 0), u32(d, 16)
        dll = cstr(_rva2off(secs, name_rva)) if name_rva else "?"
        thunk = _rva2off(secs, oft) or _rva2off(secs, ft)
        fns = []
        j = 0
        while thunk is not None and j < limit_fn:
            t = data[thunk + j * step: thunk + (j + 1) * step]
            if len(t) < step:
                break
            v = u64(t, 0) if step == 8 else u32(t, 0)
            if v == 0:
                break
            if v & (1 << (step * 8 - 1)):
                fns.append("#%d" % (v & 0xFFFF))
            else:
                ho = _rva2off(secs, v & 0x7FFFFFFF)
                fns.append(cstr(ho + 2 if ho is not None else None))
            j += 1
        out.append({"kind": "pe.import", "value": {"dll": dll, "functions": fns}})
        i += 1
    if i == 0:
        lim.append("import directory present but empty")
    return out, lim, miss


# ---------- ELF symbols ----------
def elf_symbols(path, head, limit=120):
    is64 = head[4] == 2
    endian = "<" if head[5] == 1 else ">"
    def rd(fmt, off, data):
        return struct.unpack_from(endian + fmt, data, off)[0]
    with open(path, "rb") as f:
        data = f.read(min(os.path.getsize(path), 64 << 20))
    if is64:
        shoff, shentsize, shnum = rd("Q", 40, data), rd("H", 58, data), rd("H", 60, data)
    else:
        shoff, shentsize, shnum = rd("I", 32, data), rd("H", 46, data), rd("H", 48, data)
    if not (shoff and shnum and shentsize):
        return [], ["no section header table"], ["symbols"]
    secs = []
    for i in range(min(shnum, 256)):
        o = shoff + i * shentsize
        secs.append({"type": rd("I", o + 4, data),
                     "off": rd("Q", o + 24, data) if is64 else rd("I", o + 16, data),
                     "size": rd("Q", o + 32, data) if is64 else rd("I", o + 20, data),
                     "entsize": rd("Q", o + 56, data) if is64 else rd("I", o + 36, data),
                     "link": rd("I", o + 40, data) if is64 else rd("I", o + 24, data)})
    syms = []
    for s in secs:
        if s["type"] not in (2, 11) or not s["entsize"]:
            continue
        if not (0 < s["link"] < len(secs)):
            continue
        stroff = secs[s["link"]]["off"]
        for k in range(min(s["size"] // s["entsize"], limit)):
            o = s["off"] + k * s["entsize"]
            if o + s["entsize"] > len(data):
                break
            nameoff = rd("I", o, data)
            val = rd("Q", o + 8, data) if is64 else rd("I", o + 4, data)
            info = data[o + 4] if is64 else data[o + 12]
            if not nameoff:
                continue
            so = stroff + nameoff
            end = data.find(b"\0", so, so + 256)
            name = data[so:end if end > 0 else so + 256].decode("latin1", "replace")
            syms.append({"kind": "elf.symbol", "at": hex(val),
                         "value": {"name": name, "type": info & 0xF}})
            if len(syms) >= limit:
                break
        if len(syms) >= limit:
            break
    if not syms:
        return [], ["symbol table absent (stripped?)"], ["symbols"]
    return syms, [], []


# ---------- WASM ----------
WASM_SECTIONS = {0: "custom", 1: "type", 2: "import", 3: "function", 4: "table",
                 5: "memory", 6: "global", 7: "export", 8: "start", 9: "element",
                 10: "code", 11: "data", 12: "datacount"}


def _leb128(data, off):
    """Unsigned LEB128. Returns (value, next_offset) or (None, off) if malformed."""
    result, shift = 0, 0
    while off < len(data):
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, off
        shift += 7
        if shift > 28:
            break
    return None, off


WASM_VALTYPES = {0x7F: "i32", 0x7E: "i64", 0x7D: "f32", 0x7C: "f64",
                 0x7B: "v128", 0x70: "funcref", 0x6F: "externref", 0x40: "empty"}


def _wasm_types(data, off, end, limit=32):
    """Type section: function signatures as (params, results) value-type names."""
    count, p = _leb128(data, off)
    if count is None:
        return None, [], ["type section count is malformed"]
    sigs, lim = [], []
    for _ in range(min(count, limit)):
        if p >= end:
            lim.append("type section ended early")
            break
        if data[p] != 0x60:
            lim.append("type entry at file+0x%X is not a func type (0x60)" % p)
            break
        p += 1
        nparams, p = _leb128(data, p)
        if nparams is None or p + nparams > end:
            lim.append("parameter vector truncated")
            break
        params = [WASM_VALTYPES.get(data[p + i], "0x%02x" % data[p + i])
                  for i in range(min(nparams, 64))]
        p += nparams
        nres, p = _leb128(data, p)
        if nres is None or p + nres > end:
            lim.append("result vector truncated")
            break
        results = [WASM_VALTYPES.get(data[p + i], "0x%02x" % data[p + i])
                   for i in range(min(nres, 16))]
        p += nres
        sigs.append({"params": params, "results": results})
    return count, sigs, lim


def _wasm_codes(data, off, end, limit=512):
    """Code section: number of function bodies and their total declared bytes."""
    count, p = _leb128(data, off)
    if count is None:
        return None, 0, ["code section count is malformed"]
    total = 0
    for _ in range(min(count, limit)):
        sz, p = _leb128(data, p)
        if sz is None or p + sz > end:
            return count, total, ["code body at file+0x%X is truncated" % p]
        total += sz
        p += sz
    return count, total, []


def _wasm_skip_desc(data, p, kind):
    """Advance past an import descriptor. Returns None when it cannot be sized safely."""
    if kind == 0:
        _, p = _leb128(data, p)
        return p
    if kind == 1:                                    # table: reftype + limits
        p += 1
        flags = data[p]
        p += 1
        _, p = _leb128(data, p)
        if flags & 1:
            _, p = _leb128(data, p)
        return p
    if kind == 2:                                    # memory: limits
        flags = data[p]
        p += 1
        _, p = _leb128(data, p)
        if flags & 1:
            _, p = _leb128(data, p)
        return p
    if kind == 3:                                    # global: valtype + mut
        return p + 2
    return None


def _wasm_imports(data, off, end, limit=64):
    """Import section: count, entries (module/field/kind) and a kind histogram."""
    count, p = _leb128(data, off)
    if count is None:
        return None, [], {}
    entries, kinds = [], {}
    for _ in range(min(count, limit)):
        mlen, p = _leb128(data, p)
        if mlen is None or p + mlen > end:
            break
        mod = data[p:p + mlen].decode("utf-8", "replace")
        p += mlen
        flen, p = _leb128(data, p)
        if flen is None or p + flen > end:
            break
        fld = data[p:p + flen].decode("utf-8", "replace")
        p += flen
        if p >= end:
            break
        kind = data[p]
        p += 1
        kn = {0: "func", 1: "table", 2: "memory", 3: "global"}.get(kind, "kind_%d" % kind)
        kinds[kn] = kinds.get(kn, 0) + 1
        entries.append({"module": mod, "field": fld, "kind": kn})
        p2 = _wasm_skip_desc(data, p, kind)
        if p2 is None or p2 <= p or p2 > end:
            break
        p = p2
    return count, entries, kinds


def _wasm_exports(data, off, end, limit=64):
    """Export section: count + names. Returns (count, names); names may be a prefix."""
    count, p = _leb128(data, off)
    if count is None:
        return None, []
    names = []
    for _ in range(min(count, limit)):
        nlen, p = _leb128(data, p)
        if nlen is None or p + nlen > end:
            break
        names.append(data[p:p + nlen].decode("utf-8", "replace"))
        p += nlen
        if p + 1 > end:
            break
        p += 1                      # export kind
        _, p = _leb128(data, p)     # index
        if p is None:
            break
    return count, names


def parse_wasm(path):
    """Section-level WASM inventory. Types, imports and code bodies are NOT decoded (declared)."""
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        data = f.read(min(size, 8 << 20))
    if len(data) < 8 or data[:4] != b"\x00asm":
        return {}, ["missing WASM magic (\\0asm)"], ["wasm_header"], []
    version = u32(data, 4)
    obs, lim, miss = [], [], ["import_entries", "export_entries", "type_signatures", "code_bodies"]
    if version != 1:
        lim.append("unexpected binary version %d (spec version is 1)" % version)
        miss.append("wasm_version")
    sections, off, truncated = [], 8, False
    imp = exp = typ = cod = None
    while off < len(data):
        sid = data[off]
        ssize, noff = _leb128(data, off + 1)
        if ssize is None:
            lim.append("malformed LEB128 section size at file+0x%X" % off)
            miss.append("wasm_sections")
            break
        name = WASM_SECTIONS.get(sid, "unknown(%d)" % sid)
        entry = {"id": sid, "name": name, "size": ssize, "at": hex(off)}
        if noff + ssize > len(data):
            entry["truncated"] = True
            truncated = True
            sections.append(entry)
            lim.append("section %r declares %d bytes but only %d remain"
                       % (name, ssize, len(data) - noff))
            miss.append("wasm_section_payloads")
            break
        if sid == 0:
            nlen, nstart = _leb128(data, noff)
            if nlen and nstart + nlen <= len(data):
                entry["name"] = "custom:" + data[nstart:nstart + nlen].decode("utf-8", "replace")
        if sid == 10 and cod is None:
            cod = (noff, noff + ssize)
        if sid == 1 and typ is None:
            typ = (noff, noff + ssize)
        if sid == 2 and imp is None:
            imp = (noff, noff + ssize)
        if sid == 7 and exp is None:
            exp = (noff, noff + ssize)
        sections.append(entry)
        off = noff + ssize
    exp_count, exp_names = None, []
    if exp:
        exp_count, exp_names = _wasm_exports(data, exp[0], exp[1])
        if exp_count is not None:
            miss = [m for m in miss if m != "export_entries"]
    imp_count, imp_entries, imp_kinds = None, [], {}
    if imp:
        imp_count, imp_entries, imp_kinds = _wasm_imports(data, imp[0], imp[1])
        if imp_count is not None:
            miss = [m for m in miss if m != "import_entries"]
    type_count, type_sigs, type_lim = None, [], []
    if typ:
        type_count, type_sigs, type_lim = _wasm_types(data, typ[0], typ[1])
        lim += type_lim
        if type_count is not None:
            miss = [m for m in miss if m != "type_signatures"]
    code_count, code_bytes, code_lim = None, 0, []
    if cod:
        code_count, code_bytes, code_lim = _wasm_codes(data, cod[0], cod[1])
        lim += code_lim
        if code_count is not None:
            miss = [m for m in miss if m != "code_bodies"]
    summary = {"version": version, "bytes_read": len(data), "file_size": size,
               "sections": len(sections),
               "section_names": [s["name"] for s in sections],
               "code_bodies": code_count,
               "code_body_bytes": code_bytes,
               "type_count": type_count,
               "type_signatures": ["(%s)->(%s)" % (",".join(s["params"]), ",".join(s["results"]))
                                   for s in type_sigs[:16]],
               "export_count": exp_count,
               "export_names": exp_names[:16],
               "import_count": imp_count,
               "import_modules": sorted({e["module"] for e in imp_entries})[:16],
               "import_kinds": imp_kinds,
               "truncated": truncated}
    for s in sections:
        obs.append({"kind": "wasm.section", "at": s["at"],
                    "value": {"id": s["id"], "name": s["name"], "size": s["size"]}})
    if not sections:
        lim.append("no sections after the header (empty module)")
    return summary, lim, miss, obs


# ---------- Android binary XML (AXML) ----------
def _axml_pool(data, off, hsize):
    """Decode one RES_STRING_POOL chunk. Returns (strings, is_utf8)."""
    scount = u32(data, off + 8)
    flags = u32(data, off + 16)
    sstart = u32(data, off + 20)
    utf8 = bool(flags & 0x100)
    base = off + sstart
    out = []
    for i in range(min(scount, 4096)):
        p = base + u32(data, off + hsize + i * 4)
        if p >= len(data):
            break
        if utf8:
            n = data[p]
            p += 1
            if n & 0x80:
                n = ((n & 0x7F) << 8) | data[p]
                p += 1
            bl = data[p]
            p += 1
            if bl & 0x80:
                bl = ((bl & 0x7F) << 8) | data[p]
                p += 1
            out.append(data[p:p + bl].decode("utf-8", "replace"))
        else:
            n = u16(data, p)
            p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | u16(data, p)
                p += 2
            out.append(data[p:p + n * 2].decode("utf-16-le", "replace"))
    return out, utf8


def _axml_elements(data):
    """Walk AXML chunks and return (strings, elements[{'name','attrs'}])."""
    strings, off, elems = [], 8, []
    while off + 8 <= len(data):
        ctype, chsize, csize = u16(data, off), u16(data, off + 2), u32(data, off + 4)
        if csize < 8:
            break
        if ctype == 0x0001:
            strings, _ = _axml_pool(data, off, chsize)
        elif ctype == 0x0102:                       # RES_XML_START_ELEMENT
            ext = off + 16
            if ext + 20 <= len(data):
                name_i = u32(data, ext + 4)
                a_start, a_size, a_count = u16(data, ext + 8), u16(data, ext + 10), u16(data, ext + 12)
                attrs = {}
                for k in range(min(a_count, 64)):
                    ao = ext + a_start + k * a_size
                    if ao + 20 > len(data):
                        break
                    an, raw = u32(data, ao + 4), u32(data, ao + 8)
                    dtype, val = data[ao + 15], u32(data, ao + 16)
                    aname = strings[an] if an < len(strings) else "attr_%d" % an
                    if raw != 0xFFFFFFFF and raw < len(strings):
                        attrs[aname] = strings[raw]
                    elif dtype == 0x10:
                        attrs[aname] = val
                    elif dtype == 0x03 and val < len(strings):
                        attrs[aname] = strings[val]
                    else:
                        attrs[aname] = val
                ename = strings[name_i] if name_i < len(strings) else "el_%d" % name_i
                elems.append({"name": ename, "attrs": attrs})
        off += csize
    return strings, elems


APK_SIG_MAGIC = b"APK Sig Block 42"
APK_SIG_IDS = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}


def apk_signing_block(path, size):
    """Detect the APK Signing Block that sits just before the central directory."""
    if size < 64:
        return {"present": False, "schemes": []}, ["file too small for a signing block"], []
    with open(path, "rb") as f:
        f.seek(max(0, size - 65557))
        tail = f.read()
    eocd = tail.rfind(b"PK\x05\x06")
    if eocd < 0:
        return {"present": False, "schemes": []}, ["no EOCD record: not a well-formed zip"], []
    cd_off = u32(tail, eocd + 16)
    if cd_off < 32 or cd_off > size:
        return {"present": False, "schemes": []}, ["central directory offset is out of range"], []
    with open(path, "rb") as f:
        f.seek(cd_off - 24)
        pre = f.read(24)
    if len(pre) < 24 or pre[8:24] != APK_SIG_MAGIC:
        return ({"present": False, "schemes": [],
                 "note": "no v2/v3 signing block; v1-only or unsigned"},
                ["APK Signing Block absent: this APK cannot be installed on API 30+ without it"],
                [])
    block_size = struct.unpack("<Q", pre[:8])[0]
    ids = []
    start = cd_off - 8 - block_size
    if 0 <= start < cd_off:
        with open(path, "rb") as f:
            f.seek(start)
            blk = f.read(min(block_size + 8, 1 << 20))
        p = 8
        limit = len(blk) - 24          # exclude the trailing size + magic
        while p + 12 <= limit and len(ids) < 16:
            plen = struct.unpack_from("<Q", blk, p)[0]
            pid = struct.unpack_from("<I", blk, p + 8)[0]
            ids.append(APK_SIG_IDS.get(pid, "id_%08x" % pid))
            if plen == 0:
                break
            p += 8 + plen
    obs = [{"kind": "apk.signing_block", "at": "file+0x%X" % cd_off,
            "value": {"bytes": block_size + 8, "pairs": ids}}]
    return ({"present": True, "block_bytes": block_size + 8, "schemes": ids},
            [], obs)


def _dex_header(raw):
    """Read the fixed dex header fields. Code and strings are NOT decoded."""
    if len(raw) < 0x70 or raw[:4] != b"dex\n":
        return None, ["not a dex header (magic mismatch)"]

    def u(o):
        return u32(raw, o)

    return {"dex_version": raw[4:7].decode("latin1", "replace"),
            "file_size": u(32),
            "string_ids": u(56),
            "type_ids": u(64),
            "proto_ids": u(72),
            "field_ids": u(80),
            "method_ids": u(88),
            "class_defs": u(96)}, []


# ---------- APK ----------
def parse_apk(path):
    """Zip-level APK inventory. Code and manifest attributes are NOT parsed (declared)."""
    obs, lim, miss = [], [], ["manifest_attributes", "dex_code", "apk_signing_block"]
    try:
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
            names = [i.filename for i in infos]
            sizes = {i.filename: i.file_size for i in infos}
            try:
                mraw = z.read("AndroidManifest.xml")
            except Exception:
                mraw = b""
    except Exception as exc:
        return {}, ["zip read failed: %s" % exc], ["apk_entries"], []
    mhead = mraw[:8]
    dex = sorted(n for n in names if n.endswith(".dex") and "/" not in n)
    abis = sorted({n.split("/")[1] for n in names
                   if n.startswith("lib/") and n.count("/") >= 2})
    sig = sorted(n for n in names if n.startswith("META-INF/")
                 and n.upper().endswith((".RSA", ".DSA", ".EC", ".SF", ".MF")))
    summary = {
        "entries": len(names),
        "dex_files": len(dex),
        "dex_bytes": sum(sizes.get(n, 0) for n in dex),
        "dex_names": dex[:8],
        "native_abis": abis,
        "has_manifest": "AndroidManifest.xml" in names,
        "manifest_is_binary_xml": mhead[:4] == b"\x03\x00\x08\x00",
        "has_resources_arsc": "resources.arsc" in names,
        "v1_signature_files": len(sig),
    }
    is_axml = mhead[:4] == b"\x03\x00\x08\x00"
    obs.append({"kind": "apk.dex", "value": {"count": len(dex), "bytes": summary["dex_bytes"]}})
    dex_stats = {"dex_class_defs": 0, "dex_method_ids": 0, "dex_string_ids": 0, "dex_per_file": []}
    if dex:
        try:
            with zipfile.ZipFile(path) as z:
                for dn in dex[:8]:
                    info, dlim = _dex_header(z.read(dn)[:0x100])
                    if info:
                        dex_stats["dex_class_defs"] += info["class_defs"]
                        dex_stats["dex_method_ids"] += info["method_ids"]
                        dex_stats["dex_string_ids"] += info["string_ids"]
                        dex_stats["dex_per_file"].append(
                            {"name": dn, "version": info["dex_version"],
                             "class_defs": info["class_defs"], "method_ids": info["method_ids"]})
                    else:
                        lim.extend(dlim)
        except Exception as exc:
            lim.append("dex read failed: %s" % exc)
        if dex_stats["dex_per_file"]:
            miss = [m for m in miss if m != "dex_code"]
    summary.update(dex_stats)
    for abi in abis:
        obs.append({"kind": "apk.abi", "value": abi})
    if is_axml and mraw:
        _, elems = _axml_elements(mraw)
        perms, ns_ok = [], False
        for e in elems:
            a = e["attrs"]
            if e["name"] == "manifest":
                ns_ok = True
                summary["package"] = a.get("package")
                summary["version_name"] = a.get("versionName")
                summary["version_code"] = a.get("versionCode")
            elif e["name"] == "uses-sdk":
                summary["min_sdk"] = a.get("minSdkVersion")
                summary["target_sdk"] = a.get("targetSdkVersion")
            elif e["name"] == "uses-permission":
                perm = a.get("name")
                if perm:
                    perms.append(perm)
        summary["permissions"] = perms[:64]
        summary["permission_count"] = len(perms)
        summary["axml_elements"] = len(elems)
        if ns_ok:
            miss = [x for x in miss if x != "manifest_attributes"]
        else:
            lim.append("AXML parsed but no <manifest> element found")
        obs.append({"kind": "apk.manifest", "value": {
            "package": summary.get("package"), "permissions": len(perms)}})
    sig_sum, sig_lim, sig_obs = apk_signing_block(path, os.path.getsize(path))
    summary.update(sig_sum or {})
    lim += sig_lim
    obs += sig_obs
    miss = [x for x in miss if x != "apk_signing_block"]
    if not summary["has_manifest"]:
        lim.append("AndroidManifest.xml missing: not a normal APK or a split/config pack")
        miss.append("manifest")
    if sig:
        obs.append({"kind": "apk.signature", "value": "v1 (META-INF) present"})
    else:
        lim.append("no META-INF v1 signature; v2/v3 signing block not inspected")
    return summary, lim, miss, obs


# ---------- ASAR (Electron) ----------
def parse_asar(path):
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        head = f.read(16)
    if len(head) < 16:
        return {}, ["shorter than the 16-byte ASAR header"], ["asar_header"], []
    a, s1, s2, s3 = struct.unpack("<IIII", head)
    lim, miss = [], ["file_payloads", "integrity_fields", "unpacked_entries"]
    if not (a == 4 and s1 == s2 + 4 and s2 == s3 + 4):
        lim.append("header is not the expected nested Pickle (a=%d s1=%d s2=%d s3=%d)"
                   % (a, s1, s2, s3))
        miss.append("asar_header")
    if s3 <= 0 or 16 + s3 > size:
        return ({}, lim + ["JSON header length %d impossible in a %d-byte file" % (s3, size)],
                miss + ["asar_json"], [])
    with open(path, "rb") as f:
        f.seek(16)
        jb = f.read(s3)
    try:
        hdr = json.loads(jb.decode("utf-8"))
    except Exception as exc:
        return {}, lim + ["JSON header is not UTF-8 JSON: %s" % exc], miss + ["asar_json"], []

    def walk(node):
        count, total, integ, unpacked = 0, 0, 0, 0
        for ent in (node or {}).values():
            if isinstance(ent, dict) and "files" in ent:
                c, t, i, u = walk(ent["files"])
                count += c
                total += t
                integ += i
                unpacked += u
            elif isinstance(ent, dict):
                count += 1
                total += int(ent.get("size") or 0)
                if ent.get("integrity"):
                    integ += 1
                if ent.get("unpacked"):
                    unpacked += 1
        return count, total, integ, unpacked

    count, total, integ, unpacked = walk(hdr.get("files"))
    data_start = 16 + s3
    payload = size - data_start
    summary = {"header_bytes": s3, "data_start": hex(data_start),
               "files": count, "declared_bytes": total, "payload_bytes": payload,
               "files_with_integrity": integ,
               "integrity_present": integ > 0,
               "unpacked_entries": unpacked,
               "top_level": sorted((hdr.get("files") or {}).keys())[:20]}
    if integ:
        miss = [m for m in miss if m != "integrity_fields"]
    else:
        lim.append("no integrity block in the header: this archive is not tamper-checked")
    miss = [m for m in miss if m != "unpacked_entries"]
    if total and payload < total:
        lim.append("declared file bytes exceed payload: archive may be truncated")
        miss.append("file_payloads")
    obs = [{"kind": "asar.header", "at": "file+0x0",
            "value": {"a": a, "s1": s1, "s2": s2, "s3": s3}}]
    return summary, lim, miss, obs


# ---------- Mach-O ----------
MACHO_TYPES = {1: "MH_OBJECT", 2: "MH_EXECUTE", 6: "MH_DYLIB", 8: "MH_BUNDLE", 11: "MH_KEXT_BUNDLE"}
MACHO_CPUS = {0x0100000C: "arm64", 0x01000007: "x86_64", 12: "arm", 7: "x86"}
MACHO_DYLIB_CMDS = {0xC: "load", 0x80000018: "weak", 0x8000001F: "reexport", 0x20: "lazy"}


def _macho_cs_entitlements(data, cs_off, cs_size):
    """Walk CS_SuperBlob and pull the entitlements plist keys. Returns (present, keys, limits)."""
    if cs_size < 12 or cs_off + cs_size > len(data):
        return None, [], ["code signature blob lies outside the file"]

    def be32(o):
        return struct.unpack_from(">I", data, o)[0]

    magic = be32(cs_off)
    if magic != 0xFADE0CC0:
        return None, [], ["code signature magic 0x%08X is not a SuperBlob" % magic]
    count = be32(cs_off + 8)
    ent_off = None
    for i in range(min(count, 32)):
        io = cs_off + 12 + i * 8
        if io + 8 > cs_off + cs_size:
            break
        if be32(io) == 5:                       # CS_ENTITLEMENTS
            ent_off = cs_off + be32(io + 4)
    if ent_off is None:
        return False, [], []
    if ent_off + 8 > len(data):
        return None, [], ["entitlements blob offset lies outside the file"]
    if be32(ent_off) != 0xFADE7171:
        return None, [], ["entitlements magic is not CSMAGIC_ENTITLEMENTS"]
    blen = be32(ent_off + 4)
    xml = data[ent_off + 8: ent_off + blen]
    if not xml:
        return None, [], ["entitlements blob is empty"]
    keys = [m.group(1).decode("utf-8", "replace")
            for m in re.finditer(rb"<key>([^<]{1,160})</key>", xml)]
    return True, keys, []


def parse_macho(path):
    with open(path, "rb") as f:
        data = f.read(min(os.path.getsize(path), 16 << 20))
    if len(data) < 32:
        return {}, ["shorter than a Mach-O header"], ["macho_header"], []
    magic = u32(data, 0)
    if magic == 0xCAFEBABE:
        return ({"fat": True}, ["universal (fat) binary: slices not walked in this build"],
                ["macho_slices"], [])
    cpu, filetype = u32(data, 4), u32(data, 12)
    ncmds, sizeofcmds = u32(data, 16), u32(data, 20)
    obs = []
    lim, miss = [], ["codesign_entitlements"]
    if magic not in (0xFEEDFACF, 0xFEEDFACE):
        lim.append("magic 0x%08X is not a little-endian Mach-O (big-endian not handled)" % magic)
        miss.append("macho_header")
    segs, off = [], 32
    deps = []
    symtab = None
    cs = None
    for _ in range(min(ncmds, 128)):
        if off + 8 > len(data):
            lim.append("load commands cut off inside the first 8 KiB")
            miss.append("load_commands")
            break
        cmd, cmdsize = u32(data, off), u32(data, off + 4)
        if cmdsize < 8:
            lim.append("invalid load command size at file+0x%X" % off)
            break
        if cmd == 0x2 and off + 24 <= len(data):
            symtab = (u32(data, off + 8), u32(data, off + 12), u32(data, off + 16))
        if cmd == 0x1D and off + 16 <= len(data):
            cs = (u32(data, off + 8), u32(data, off + 12))
        if cmd == 0x19 and off + 72 <= len(data):
            segs.append(data[off + 8:off + 24].rstrip(b"\x00").decode("latin1", "replace"))
        elif cmd in MACHO_DYLIB_CMDS and off + 24 <= len(data):
            name_off = u32(data, off + 8)
            p = off + name_off
            if 0 < name_off < cmdsize and p < off + cmdsize <= len(data):
                endb = data.find(b"\x00", p, off + cmdsize)
                dep = data[p:endb if endb > 0 else off + cmdsize].decode("latin1", "replace")
                deps.append({"kind": MACHO_DYLIB_CMDS[cmd], "path": dep})
        off += cmdsize
    summary = {"cpu": MACHO_CPUS.get(cpu, hex(cpu)),
               "filetype": MACHO_TYPES.get(filetype, filetype),
               "ncmds": ncmds, "sizeofcmds": sizeofcmds, "segments": segs,
               "dependencies": [d["path"] for d in deps],
               "dependency_count": len(deps)}
    symbols = []
    if symtab and symtab[0] and symtab[1] and symtab[2]:
        sym_off, nsyms, str_off = symtab
        for k in range(min(nsyms, 64)):
            o = sym_off + k * 16
            if o + 16 > len(data):
                lim.append("symbol table truncated at entry %d" % k)
                miss.append("symbol_names")
                break
            strx = u32(data, o)
            if not strx:
                continue
            so = str_off + strx
            endb = data.find(b"\x00", so, so + 256)
            nm = data[so:endb if endb > 0 else so + 256].decode("latin1", "replace")
            symbols.append({"name": nm, "type": hex(data[o + 4]), "value": hex(u64(data, o + 8))})
        summary["symbol_count"] = nsyms
        summary["symbol_names"] = [s["name"] for s in symbols[:24]]
        obs += [{"kind": "macho.symbol", "value": s} for s in symbols]
    elif symtab is None:
        lim.append("no LC_SYMTAB: image is stripped or was linked without symbols")
        miss.append("symbol_names")
    if cs:
        ent_present, ent_keys, ent_lim = _macho_cs_entitlements(data, cs[0], cs[1])
        summary["entitlements_present"] = ent_present
        summary["entitlement_keys"] = ent_keys[:20]
        lim += ent_lim
        if ent_present is not None:
            miss = [m for m in miss if m != "codesign_entitlements"]
        if ent_keys:
            obs.append({"kind": "macho.entitlements", "value": ent_keys[:20]})
    else:
        summary["entitlements_present"] = False
        lim.append("no LC_CODE_SIGNATURE: unsigned image, or the signature was stripped")
        miss = [m for m in miss if m != "codesign_entitlements"]
    for s in segs:
        obs.append({"kind": "macho.segment", "value": s})
    for d in deps:
        obs.append({"kind": "macho.dependency", "value": d})
    if not segs:
        lim.append("no LC_SEGMENT_64 found: statically odd or truncated image")
    return summary, lim, miss, obs


# ---------- PE resources / certificate table ----------
RT_NAMES = {1: "cursor", 2: "bitmap", 3: "icon", 4: "menu", 5: "dialog", 6: "string",
            7: "fontdir", 8: "font", 9: "accelerator", 10: "rcdata", 11: "messagetable",
            12: "groupcursor", 14: "groupicon", 16: "version", 17: "dlginclude",
            19: "plugplay", 21: "anicursor", 22: "aniicon", 23: "html", 24: "manifest"}


def _res_name(data, base, field):
    """Decode a resource directory name: high bit means a UTF-16 string offset."""
    if not field & 0x80000000:
        return None
    off = base + (field & 0x7FFFFFFF)
    if off + 2 > len(data):
        return "?"
    n = u16(data, off)
    raw = data[off + 2:off + 2 + n * 2]
    return raw.decode("utf-16-le", "replace") or "?"


def pe_resources(path):
    """Walk the resource directory tree: type names + leaf count. Payloads are not decoded."""
    meta = _pe_meta(path)
    if not meta:
        return {}, ["pe headers unreadable"], ["resources"], []
    opt, secs = meta["opt"], meta["secs"]
    rva, size = u32(opt, meta["dd"] + 16), u32(opt, meta["dd"] + 20)
    if not rva or not size:
        return ({"resource_types": [], "resource_leaves": 0},
                ["no resource directory: this image carries no resources"],
                [], [])
    base = _rva2off(secs, rva)
    if base is None:
        return {}, ["resource directory RVA is not mapped"], ["resources"], []
    with open(path, "rb") as f:
        data = f.read()
    types, leaves = [], [0]

    def walk(off, depth):
        if depth > 2 or off + 16 > len(data) or leaves[0] > 512:
            return
        named, ids = u16(data, off + 12), u16(data, off + 14)
        for i in range(min(named + ids, 32)):
            e = off + 16 + i * 8
            if e + 8 > len(data):
                break
            name, ptr = u32(data, e), u32(data, e + 4)
            if ptr & 0x80000000:
                if depth == 0:
                    if name & 0x80000000:
                        types.append(_res_name(data, base, name))
                    else:
                        types.append(RT_NAMES.get(name, "id:%d" % name))
                walk(base + (ptr & 0x7FFFFFFF), depth + 1)
            else:
                leaves[0] += 1

    walk(base, 0)
    obs = [{"kind": "pe.resource_type", "value": t} for t in types]
    obs.append({"kind": "pe.resource_leaves", "value": leaves[0]})
    return ({"resource_types": types, "resource_leaves": leaves[0]},
            [], ["resource_payloads"], obs)


def pe_signature(path):
    """Certificate table presence. The PKCS#7 blob itself is not validated."""
    meta = _pe_meta(path)
    if not meta:
        return {}, ["pe headers unreadable"], ["digital_signature"], []
    opt = meta["opt"]
    off = u32(opt, meta["dd"] + 32)
    size = u32(opt, meta["dd"] + 36)
    if not size:
        return ({"signed": False, "certificate_table_bytes": 0},
                ["no certificate table: image is unsigned"], [], [])
    lim = ["certificate blob is not parsed or validated (no chain, no digest check)"]
    with open(path, "rb") as f:
        f.seek(off)
        head = f.read(8)
    obs = [{"kind": "pe.certificate_table", "at": "file+0x%X" % off,
            "value": {"bytes": size}}]
    summary = {"signed": True, "certificate_table_bytes": size,
               "certificate_offset": hex(off)}
    if len(head) >= 8:
        length, rev, ctype = u32(head, 0), u16(head, 4), u16(head, 6)
        summary.update({"win_cert_length": length, "win_cert_revision": hex(rev),
                        "win_cert_type": hex(ctype)})
        obs.append({"kind": "pe.win_certificate", "at": "file+0x%X" % off,
                    "value": {"length": length, "revision": hex(rev), "type": hex(ctype)}})
        if size < 8:
            lim.append("certificate table smaller than a WIN_CERTIFICATE header")
    return summary, lim, ["signature_pkcs7"], obs


# ---------- PE base relocations ----------
PE_RELOC_TYPES = {0: "ABSOLUTE", 1: "HIGH", 2: "LOW", 3: "HIGHLOW",
                  4: "HIGHADJ", 5: "MIPS_JMPADDR", 10: "DIR64"}


def pe_relocations(path):
    """Type distribution of IMAGE_BASE_RELOCATION entries. Individual fixups are not listed."""
    meta = _pe_meta(path)
    if not meta:
        return {}, ["pe headers unreadable"], ["relocations"], []
    opt, secs = meta["opt"], meta["secs"]
    rva, size = u32(opt, meta["dd"] + 40), u32(opt, meta["dd"] + 44)
    if not rva or not size:
        return ({"relocation_blocks": 0, "relocation_entries": 0, "relocation_types": {}},
                ["no base relocation directory: fixed-address image, or relocs were stripped"],
                [], [])
    base = _rva2off(secs, rva)
    if base is None:
        return {}, ["relocation directory RVA is not mapped"], ["relocations"], []
    with open(path, "rb") as f:
        data = f.read()
    counts, blocks, entries = {}, 0, 0
    p, end = base, min(base + size, len(data))
    while p + 8 <= end and blocks < 4096:
        bsz = u32(data, p + 4)
        if bsz < 8:
            break
        for k in range(min((bsz - 8) // 2, 16384)):
            eo = p + 8 + k * 2
            if eo + 2 > end:
                break
            t = u16(data, eo) >> 12
            name = PE_RELOC_TYPES.get(t, "type_%d" % t)
            counts[name] = counts.get(name, 0) + 1
            entries += 1
        blocks += 1
        p += bsz
    obs = [{"kind": "pe.relocation_type", "value": {"type": k, "count": v}}
           for k, v in sorted(counts.items(), key=lambda kv: -kv[1])[:12]]
    summary = {"relocation_blocks": blocks, "relocation_entries": entries,
               "relocation_types": counts}
    return summary, [], [], obs


# ---------- PE ----------
def parse_pe(path, head):
    # M7-M10 parse imports, resources, signature and relocations; nothing left to declare here.
    obs, lim, miss = [], [], []
    fsize = os.path.getsize(path)
    if head[:2] != b"MZ":
        return None, ["not MZ"], ["pe"]
    e_lfanew = u32(head, 0x3C)
    with open(path, "rb") as f:
        f.seek(e_lfanew); nt = f.read(264)
        if nt[:4] != b"PE\0\0":
            return None, ["PE signature missing at e_lfanew"], ["pe"]
        machine = u16(nt, 4)
        nsec = u16(nt, 6)
        opt_magic = u16(nt, 24)
        pe32p = opt_magic == 0x20B
        entry = u32(nt, 40)
        image_base = u64(nt, 48) if pe32p else u32(nt, 52)
        dllchar = u16(nt, 2 + 20 + (0x46 if pe32p else 0x42))
        sec_off = 24 + u16(nt, 20)
        secs = []
        f.seek(e_lfanew + sec_off)
        for i in range(min(nsec, 96)):
            sh = f.read(40)
            if len(sh) < 40: break
            name = sh[:8].rstrip(b"\0").decode("latin1", "replace")
            secs.append({"name": name, "vsize": u32(sh, 8), "vaddr": u32(sh, 12),
                         "rawsize": u32(sh, 16), "rawptr": u32(sh, 20),
                         "flags": hex(u32(sh, 36))})
    obs.append({"kind": "pe.machine", "value": hex(machine)})
    obs.append({"kind": "pe.image_base", "value": hex(image_base)})
    obs.append({"kind": "pe.entry_rva", "at": "file+0x%X" % (e_lfanew + 40), "value": hex(entry)})
    obs.append({"kind": "pe.is_dll", "value": bool(dllchar & 0x2000)})
    obs.append({"kind": "pe.sections", "value": secs})
    if any(s["name"].upper().startswith("UPX") for s in secs):
        obs.append({"kind": "pe.packed_hint", "value": "UPX section names present"})
    if fsize < max([s["rawptr"] + s["rawsize"] for s in secs] or [0]):
        lim.append("a section extends beyond EOF (truncated artifact?)")
        miss.append("complete_section_bytes")
    imp_obs, imp_lim, imp_miss = pe_imports(path)
    obs += imp_obs
    lim += imp_lim
    miss += [m for m in imp_miss if m not in miss]
    r_sum, r_lim, r_miss, r_obs = pe_resources(path)
    s_sum, s_lim, s_miss, s_obs = pe_signature(path)
    rel_sum, rel_lim, rel_miss, rel_obs = pe_relocations(path)
    obs += r_obs + s_obs + rel_obs
    lim += r_lim + s_lim + rel_lim
    miss += [m for m in (r_miss + s_miss + rel_miss) if m not in miss]
    summary = {"machine": hex(machine), "pe32plus": pe32p, "image_base": hex(image_base),
               "entry_rva": hex(entry), "sections": len(secs),
               "section_names": [s["name"] for s in secs]}
    summary.update(r_sum or {})
    summary.update(s_sum or {})
    summary.update(rel_sum or {})
    return summary, lim, miss, obs


# ---------- ELF ----------
def elf_dynamic(path, head, limit=48):
    """Read DT_NEEDED entries from SHT_DYNAMIC. Relocations/notes stay declared."""
    is64 = head[4] == 2
    endian = "<" if head[5] == 1 else ">"

    def rd(fmt, off, data):
        return struct.unpack_from(endian + fmt, data, off)[0]

    with open(path, "rb") as f:
        data = f.read(min(os.path.getsize(path), 32 << 20))
    if is64:
        shoff, shentsize, shnum = rd("Q", 40, data), rd("H", 58, data), rd("H", 60, data)
    else:
        shoff, shentsize, shnum = rd("I", 32, data), rd("H", 46, data), rd("H", 48, data)
    if not (shoff and shnum and shentsize):
        return ({}, ["no section header table: cannot locate SHT_DYNAMIC"],
                ["dynamic"], [])
    secs = []
    for i in range(min(shnum, 256)):
        o = shoff + i * shentsize
        secs.append({"type": rd("I", o + 4, data),
                     "off": rd("Q", o + 24, data) if is64 else rd("I", o + 16, data),
                     "size": rd("Q", o + 32, data) if is64 else rd("I", o + 20, data),
                     "link": rd("I", o + 40, data) if is64 else rd("I", o + 24, data)})
    dyn = next((s for s in secs if s["type"] == 6), None)   # SHT_DYNAMIC
    if not dyn:
        return ({}, ["no SHT_DYNAMIC section: statically linked, or stripped section headers"],
                ["dynamic"], [])
    stroff = secs[dyn["link"]]["off"] if 0 < dyn["link"] < len(secs) else 0
    entsize = 16 if is64 else 8
    needed, flags = [], []
    for k in range(min(dyn["size"] // entsize, 512)):
        o = dyn["off"] + k * entsize
        if o + entsize > len(data):
            break
        tag = rd("q" if is64 else "i", o, data)
        if tag == 0:                                     # DT_NULL terminates
            break
        val = rd("Q" if is64 else "I", o + 8 if is64 else o + 4, data)
        if tag == 1 and stroff:                          # DT_NEEDED
            so = stroff + val
            end = data.find(b"\x00", so, so + 256)
            needed.append(data[so:end if end > 0 else so + 256].decode("latin1", "replace"))
        elif tag in (0x6FFFFFFB, 0x6FFFFFFE):            # FLAGS_1 / FLAGS
            flags.append(hex(val))
    if len(needed) > limit:
        needed = needed[:limit]
    obs = [{"kind": "elf.needed", "value": n} for n in needed]
    summary = {"needed": needed, "needed_count": len(needed),
               "dynamic_entries_seen": k + 1}
    return summary, [], [], obs


def elf_notes(path, head, limit=8):
    """Read SHT_NOTE entries. The GNU build-id is surfaced separately when present."""
    is64 = head[4] == 2
    endian = "<" if head[5] == 1 else ">"

    def rd(fmt, off):
        return struct.unpack_from(endian + fmt, data, off)[0]

    with open(path, "rb") as f:
        data = f.read(min(os.path.getsize(path), 32 << 20))
    if is64:
        shoff, shentsize, shnum = rd("Q", 40), rd("H", 58), rd("H", 60)
    else:
        shoff, shentsize, shnum = rd("I", 32), rd("H", 46), rd("H", 48)
    if not (shoff and shnum and shentsize):
        return {}, ["no section header table: cannot locate SHT_NOTE"], ["notes"], []
    notes = []
    for i in range(min(shnum, 256)):
        o = shoff + i * shentsize
        if rd("I", o + 4) != 7:          # SHT_NOTE
            continue
        soff = rd("Q", o + 24) if is64 else rd("I", o + 16)
        ssize = rd("Q", o + 32) if is64 else rd("I", o + 20)
        p, end = soff, min(soff + ssize, len(data))
        while p + 12 <= end and len(notes) < limit:
            nsz, dsz, ntype = rd("I", p), rd("I", p + 4), rd("I", p + 8)
            nstart = p + 12
            name = data[nstart:nstart + nsz].rstrip(b"\x00").decode("latin1", "replace")
            dstart = nstart + ((nsz + 3) & ~3)
            desc = data[dstart:dstart + dsz]
            notes.append({"name": name, "type": ntype, "desc_hex": desc[:32].hex()})
            p = dstart + ((dsz + 3) & ~3)
    build_id = next((n["desc_hex"] for n in notes if n["name"] == "GNU" and n["type"] == 3), None)
    obs = [{"kind": "elf.note", "value": n} for n in notes]
    return ({"notes": len(notes), "note_entries": notes, "build_id": build_id},
            [], [], obs)


ELF_RELOC_X86_64 = {0: "NONE", 1: "64", 2: "PC32", 3: "GOT32", 4: "PLT32", 5: "COPY",
                    6: "GLOB_DAT", 7: "JUMP_SLOT", 8: "RELATIVE", 9: "GOTPCREL", 10: "32",
                    11: "32S", 16: "DTPMOD64", 17: "DTPOFF64", 18: "TPOFF64", 19: "TLSGD",
                    20: "TLSLD", 24: "PC64", 32: "SIZE32", 33: "SIZE64", 37: "IRELATIVE"}
ELF_RELOC_AARCH64 = {0: "NONE", 257: "ABS64", 258: "ABS32", 259: "ABS16", 260: "PREL64",
                     261: "PREL32", 1024: "COPY", 1025: "GLOB_DAT", 1026: "JUMP_SLOT",
                     1027: "RELATIVE", 1028: "TLS_DTPREL64", 1029: "TLS_DTPMOD64",
                     1030: "TLS_TPREL64", 1031: "TLSDESC", 1032: "IRELATIVE"}


def elf_relocations(path, head):
    """Type distribution of SHT_RELA / SHT_REL entries. Individual fixups are not listed."""
    is64 = head[4] == 2
    endian = "<" if head[5] == 1 else ">"

    def rd(fmt, off):
        return struct.unpack_from(endian + fmt, data, off)[0]

    with open(path, "rb") as f:
        data = f.read(min(os.path.getsize(path), 32 << 20))
    machine = rd("H", 18)
    table = ELF_RELOC_X86_64 if machine == 62 else (
        ELF_RELOC_AARCH64 if machine == 183 else {})
    if is64:
        shoff, shentsize, shnum = rd("Q", 40), rd("H", 58), rd("H", 60)
    else:
        shoff, shentsize, shnum = rd("I", 32), rd("H", 46), rd("H", 48)
    if not (shoff and shnum and shentsize):
        return ({}, ["no section header table: cannot locate relocation sections"],
                ["relocations"], [])
    counts, total, seen = {}, 0, 0
    for i in range(min(shnum, 256)):
        o = shoff + i * shentsize
        stype = rd("I", o + 4)
        if stype not in (4, 9):                 # SHT_RELA / SHT_REL
            continue
        soff = rd("Q", o + 24) if is64 else rd("I", o + 16)
        ssize = rd("Q", o + 32) if is64 else rd("I", o + 20)
        entsize = (24 if stype == 4 else 16) if is64 else (12 if stype == 4 else 8)
        if not entsize:
            continue
        seen += 1
        for k in range(min(ssize // entsize, 200000)):
            eo = soff + k * entsize
            if eo + entsize > len(data):
                break
            info = rd("Q", eo + 8) if is64 else rd("I", eo + 4)
            name = table.get(info & 0xFFFFFFFF, "type_%d" % (info & 0xFFFFFFFF))
            counts[name] = counts.get(name, 0) + 1
            total += 1
    if not seen:
        return ({"relocation_sections": 0, "relocation_count": 0, "relocation_types": {}},
                ["no SHT_RELA/SHT_REL sections: statically resolved, or stripped"],
                [], [])
    obs = [{"kind": "elf.relocation_type", "value": {"type": k, "count": v}}
           for k, v in sorted(counts.items(), key=lambda kv: -kv[1])[:12]]
    return ({"relocation_sections": seen, "relocation_count": total,
             "relocation_types": counts,
             "relocation_machine": {62: "x86_64", 183: "aarch64"}.get(machine, str(machine))},
            [], [], obs)


def parse_elf(path, head):
    obs, lim, miss = [], [], []
    cls = head[4]
    is64 = cls == 2
    endian = "<" if head[5] == 1 else ">"
    # Section headers usually live at the end of the file, so parse from the whole
    # image (bounded) rather than the 4 KiB sniff buffer.
    with open(path, "rb") as fh:
        data = fh.read(min(os.path.getsize(path), 16 << 20))

    def rd(fmt, off):
        return struct.unpack_from(endian + fmt, data, off)[0]
    e_type = rd("H", 16); e_machine = rd("H", 18)
    if is64:
        entry = rd("Q", 24); shoff = rd("Q", 40); shentsize = rd("H", 58); shnum = rd("H", 60)
    else:
        entry = rd("I", 24); shoff = rd("I", 32); shentsize = rd("H", 46); shnum = rd("H", 48)
    secs = []
    if shoff and shnum and shentsize and shoff + shentsize * shnum <= len(data):
        for i in range(shnum):
            o = shoff + i * shentsize
            name = rd("I", o)
            secs.append({"name_off": name, "type": rd("I", o + 4),
                         "addr": rd("Q", o + 16) if is64 else rd("I", o + 12),
                         "size": rd("Q", o + 32) if is64 else rd("I", o + 20)})
    else:
        lim.append("section headers not present in first 4096 bytes or stripped")
        miss.append("section_headers")
    obs.append({"kind": "elf.class", "value": "ELF64" if is64 else "ELF32"})
    obs.append({"kind": "elf.endianness", "value": "little" if endian == "<" else "big"})
    obs.append({"kind": "elf.type", "value": e_type})
    obs.append({"kind": "elf.machine", "value": e_machine})
    obs.append({"kind": "elf.entry", "value": hex(entry)})
    obs.append({"kind": "elf.sections_seen", "value": len(secs)})
    sym_obs, sym_lim, sym_miss = elf_symbols(path, head)
    obs += sym_obs
    lim += sym_lim
    miss += [m for m in sym_miss if m not in miss]
    d_sum, d_lim, d_miss, d_obs = elf_dynamic(path, head)
    obs += d_obs
    lim += d_lim
    miss += [m for m in d_miss if m not in miss]
    n_sum, n_lim, n_miss, n_obs = elf_notes(path, head)
    obs += n_obs
    lim += n_lim
    miss += [m for m in n_miss if m not in miss]
    rel_sum, rel_lim, rel_miss, rel_obs = elf_relocations(path, head)
    obs += rel_obs
    lim += rel_lim
    miss += [m for m in rel_miss if m not in miss]
    base = {"class": "ELF64" if is64 else "ELF32", "type": e_type, "machine": e_machine,
            "entry": hex(entry), "sections_seen": len(secs)}
    base.update(d_sum or {})
    base.update(n_sum or {})
    base.update(rel_sum or {})
    return base, lim, miss, obs


def cmd_strings(path, minlen=6, limit=200):
    art, head = art_of(path)
    out, off, buf = [], 0, b""
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk: break
            data = buf + chunk
            base = off - len(buf)
            i = 0
            while i < len(data):
                if 32 <= data[i] < 127:
                    j = i
                    while j < len(data) and 32 <= data[j] < 127: j += 1
                    if j - i >= minlen:
                        out.append({"at": "file+0x%X" % (base + i),
                                    "value": data[i:j].decode("ascii", "replace")[:300]})
                    i = j
                else:
                    i += 1
                if len(out) >= limit: break
            if len(out) >= limit:
                return envelope("revkit strings", art,
                                {"count": len(out), "minlen": minlen, "truncated": True},
                                out, "partial",
                                ["stopped at limit %d; use --max to raise" % limit],
                                ["revkit strings FILE --minlen 10 --max 2000"])
            buf = data[-64:]; off += len(chunk)
    return envelope("revkit strings", art, {"count": len(out), "minlen": minlen},
                    out, "complete", [], ["revkit triage FILE"])


def cmd_triage(path):
    art, head = art_of(path)
    obs = [{"kind": "format.magic", "value": head[:8].hex()}]
    lim, miss = [], []
    summary = {"kind": art["kind"], "size": art["size"]}
    if art["kind"] == "pe":
        try:
            s, l, m, o = parse_pe(path, head)
            summary.update(s or {}); lim += l; miss += m; obs += o
            summary["entropy_head"] = entropy(head[:512])
        except Exception as e:
            lim.append("pe parse failed: %s" % e); miss.append("pe_headers")
    elif art["kind"] in ("elf32", "elf64"):
        try:
            s, l, m, o = parse_elf(path, head)
            summary.update(s or {}); lim += l; miss += m; obs += o
            summary["entropy_head"] = entropy(head[:512])
        except Exception as e:
            lim.append("elf parse failed: %s" % e); miss.append("elf_headers")
    elif art["kind"] == "wasm":
        s, l, m, o = parse_wasm(path)
        summary.update(s or {}); lim += l; miss += [x for x in m if x not in miss]
        obs += o; summary["entropy_head"] = entropy(head[:512])
    elif art["kind"] == "apk":
        s, l, m, o = parse_apk(path)
        summary.update(s or {}); lim += l; miss += [x for x in m if x not in miss]
        obs += o; summary["entropy_head"] = entropy(head[:512])
    elif art["kind"] == "asar":
        s, l, m, o = parse_asar(path)
        summary.update(s or {}); lim += l; miss += [x for x in m if x not in miss]; obs += o
    elif art["kind"] in ("macho32", "macho64", "macho-fat"):
        s, l, m, o = parse_macho(path)
        summary.update(s or {}); lim += l; miss += [x for x in m if x not in miss]
        obs += o; summary["entropy_head"] = entropy(head[:512])
    else:
        summary["entropy_head"] = entropy(head[:512])
        lim.append("no structural parser for kind=%s in this build" % art["kind"])
        miss.append("%s_structure" % art["kind"])
    probes = ["revkit hash FILE", "revkit strings FILE --max 500"]
    if art["kind"] == "pe": probes.append("revkit pe FILE")
    if art["kind"] in ("elf32", "elf64"): probes.append("revkit elf FILE")
    probes.append("optional backend: rizin -qc 'aaa;iI' FILE" if shutil.which("rizin") else "install rizin/ghidra for deep analysis")
    env = envelope("revkit triage", art, summary, obs,
                   "partial" if miss else "complete", lim, probes)
    env["coverage"]["missing"] = miss
    return env


def cmd_detect():
    names = ["rizin", "radare2", "rizin", "objdump", "readelf", "strings", "nm",
             "ghidraRun", "analyzeHeadless", "frida", "frida-ps", "gdb", "lldb",
             "jadx", "apktool", "baksmali", "asar", "upx", "openssl", "diec",
             "python", "node", "7z", "unzip"]
    tools = {}
    for n in sorted(set(names)):
        p = shutil.which(n)
        if not p: tools[n] = None; continue
        ver = None
        for flag in ("--version", "-version", "-V", "version"):
            try:
                r = subprocess.run([p, flag], capture_output=True, timeout=6, text=True)
                line = (r.stdout or r.stderr or "").strip().splitlines()
                if line: ver = line[0][:120]; break
            except Exception:
                continue
        tools[n] = {"path": p, "version": ver}
    have = [k for k, v in tools.items() if v]
    env = envelope("revkit detect", {"path": "-", "size": 0, "sha256": None, "kind": "env"},
                   {"available": len(have), "total": len(tools), "python": sys.version.split()[0]},
                   [{"kind": "tools", "value": tools}], "complete", [],
                   ["revkit triage TARGET"])
    return env


# ---------- disassembly backends: use what exists, declare what does not ----------
BACKEND_ORDER = ("rizin", "r2", "objdump")


def _pick_backend(preferred="auto"):
    if preferred and preferred != "auto":
        p = shutil.which(preferred)
        return (preferred, p) if p else (None, None)
    for name in BACKEND_ORDER:
        p = shutil.which(name)
        if p:
            return name, p
    return None, None


def _run_cmd(cmd, timeout=45):
    # Some backends ship as a .bat/.cmd launcher; CreateProcess cannot exec those
    # directly, so route them through cmd /c.
    if os.name == "nt" and cmd and str(cmd[0]).lower().endswith((".bat", ".cmd")):
        cmd = ["cmd", "/c"] + list(cmd)
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout,
                           text=True, errors="replace")
        return r.returncode, (r.stdout or ""), (r.stderr or "")
    except Exception as exc:
        return -1, "", str(exc)


def _parse_objdump(text, limit):
    out = []
    for line in text.splitlines():
        if ":\t" not in line:
            continue
        addr, rest = line.split(":\t", 1)
        parts = rest.split("\t")
        if len(parts) < 2:
            continue
        try:
            va = int(addr.strip(), 16)
        except ValueError:
            continue
        out.append({"kind": "insn", "at": hex(va), "value": parts[1].strip()})
        if len(out) >= limit:
            break
    return out


def _parse_rizin(text, limit):
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("0x") or " " not in line:
            continue
        va, rest = line.split(None, 1)
        out.append({"kind": "insn", "at": va, "value": rest.strip()})
        if len(out) >= limit:
            break
    return out


def cmd_disasm(path, backend="auto", count=40, start=None):
    """Disassemble via an external backend. No backend => coverage 'unknown', not a fake success."""
    art, head = art_of(path)
    name, exe = _pick_backend(backend)
    if not exe:
        env = envelope("revkit disasm", art,
                       {"backend": None, "requested": backend,
                        "reason": "no disassembler found on PATH"},
                       [], "unknown",
                       ["disassembly was not attempted: none of %s is installed"
                        % ", ".join(BACKEND_ORDER)],
                       ["install rizin or binutils objdump, then: revkit detect",
                        "revkit triage FILE   (works without any backend)"])
        env["coverage"]["missing"] = ["disassembly"]
        return env
    count = max(1, min(int(count), 500))
    if name in ("rizin", "r2"):
        target = start if start else "entry0"
        cmd = [exe, "-q", "-e", "scr.color=0", "-c", "pd %d @ %s" % (count, target), path]
    elif start:
        base = int(str(start), 0)
        cmd = [exe, "-d", "--start-address=0x%X" % base,
               "--stop-address=0x%X" % (base + count * 8), path]
    else:
        cmd = [exe, "-d", path]
    rc, out, err = _run_cmd(cmd)
    insns = _parse_objdump(out, count) if name == "objdump" else _parse_rizin(out, count)
    lim, miss = [], []
    if not insns:
        miss.append("disassembly")
        lim.append("backend %r ran (rc=%s) but produced no parsable instructions" % (name, rc))
        if err.strip():
            lim.append("backend stderr: %s" % err.strip().splitlines()[0][:200])
        cov = "unknown"
    else:
        cov = "partial"
        lim.append("only the first %d instructions of the requested region are returned" % count)
    env = envelope("revkit disasm", art,
                   {"backend": name, "backend_path": exe, "count": len(insns),
                    "start": start or "backend default"},
                   insns, cov, lim,
                   ["revkit strings FILE --max 300", "revkit triage FILE"])
    env["coverage"]["missing"] = miss
    return env


def to_markdown(env):
    """Render an envelope as a compact markdown report, for pasting into issues or notes."""
    art = env.get("artifact") or {}
    cov = env.get("coverage") or {}
    out = ["## %s" % env.get("tool", "revkit"), ""]
    out.append("| field | value |")
    out.append("| --- | --- |")
    out.append("| file | `%s` |" % os.path.basename(art.get("path") or "-"))
    out.append("| kind | `%s` |" % art.get("kind"))
    out.append("| size | %s bytes |" % art.get("size"))
    if art.get("sha256"):
        out.append("| sha256 | `%s...` |" % art["sha256"][:16])
    out.append("| coverage | **%s** |" % cov.get("overall"))
    if cov.get("missing"):
        out.append("| missing | `%s` |" % ", ".join(cov["missing"]))
    out.append("")
    sm = env.get("summary") or {}
    scalars = [(k, v) for k, v in sm.items()
               if v is None or isinstance(v, (str, int, float, bool))]
    if scalars:
        out.append("### summary")
        out.append("")
        out.append("| key | value |")
        out.append("| --- | --- |")
        for k, v in scalars[:20]:
            out.append("| %s | %s |" % (k, "—" if v is None else "`%s`" % v))
        out.append("")
    obs = env.get("observations") or []
    if obs:
        out.append("### observations (%d)" % len(obs))
        out.append("")
        for o in obs[:12]:
            out.append("- `%s` %s" % (o.get("kind"), str(o.get("value"))[:120]))
        out.append("")
    for title, key in (("limitations", "limitations"), ("next probes", "next_probes")):
        items = env.get(key) or []
        if items:
            out.append("### %s" % title)
            out.append("")
            for x in items[:8]:
                out.append("- %s" % ("`%s`" % x if key == "next_probes" else x))
            out.append("")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="revkit", description="AI-native RE toolkit (stdlib only)")
    ap.add_argument("--md", action="store_true",
                    help="render a markdown report instead of JSON (place before the subcommand)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("hash", "triage", "pe", "elf", "report"):
        sp = sub.add_parser(name); sp.add_argument("file")
    sp = sub.add_parser("strings"); sp.add_argument("file")
    sp.add_argument("--minlen", type=int, default=6); sp.add_argument("--max", type=int, default=200)
    sub.add_parser("detect")
    sp = sub.add_parser("disasm"); sp.add_argument("file")
    sp.add_argument("--backend", default="auto", help="auto | rizin | r2 | objdump")
    sp.add_argument("--count", type=int, default=40)
    sp.add_argument("--start", default=None, help="hex VA or symbol name (rizin only)")
    a = ap.parse_args(argv)

    if a.cmd == "detect":
        out = cmd_detect()
    elif a.cmd == "hash":
        art, _ = art_of(a.file)
        out = envelope("revkit hash", art, {"sha256": art["sha256"], "kind": art["kind"]},
                       [], "complete", [], ["revkit triage FILE"])
    elif a.cmd == "strings":
        out = cmd_strings(a.file, a.minlen, a.max)
    elif a.cmd == "disasm":
        out = cmd_disasm(a.file, a.backend, a.count, a.start)
    elif a.cmd in ("triage", "report"):
        out = cmd_triage(a.file)
    elif a.cmd == "pe":
        art, head = art_of(a.file)
        s, lim, miss, obs = parse_pe(a.file, head)
        out = envelope("revkit pe", art, s or {"error": "not PE"}, obs,
                       "partial" if miss else "complete", lim, ["revkit strings FILE --max 300"])
        out["coverage"]["missing"] = miss
    elif a.cmd == "elf":
        art, head = art_of(a.file)
        s, lim, miss, obs = parse_elf(a.file, head)
        out = envelope("revkit elf", art, s or {"error": "not ELF"}, obs,
                       "partial" if miss else "complete", lim, ["revkit strings FILE --max 300"])
        out["coverage"]["missing"] = miss
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    if getattr(a, "md", False):
        print(to_markdown(out))
    else:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
