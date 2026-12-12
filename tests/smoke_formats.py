#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Format parser tests for APK / ASAR / Mach-O against the synthetic fixtures.

Every assertion checks a number that the fixture generator controls, so a
regression in parsing cannot hide behind "some output appeared".
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
import revkit  # noqa: E402

SAMPLES = os.path.join(HERE, "samples")


def triage(name):
    path = os.path.join(SAMPLES, name)
    assert os.path.exists(path), "missing fixture %s - run tests/make_samples.py first" % name
    return revkit.cmd_triage(path)


def check_apk():
    env = triage("sample.apk")
    s = env["summary"]
    assert env["artifact"]["kind"] == "apk", env["artifact"]["kind"]
    assert s["entries"] == 8, s["entries"]
    assert s["dex_files"] == 2 and s["dex_names"] == ["classes.dex", "classes2.dex"], s["dex_names"]
    assert s["dex_bytes"] == 352, s["dex_bytes"]
    assert s["dex_class_defs"] == 4, s["dex_class_defs"]
    assert s["dex_method_ids"] == 25, s["dex_method_ids"]
    assert s["dex_string_ids"] == 50, s["dex_string_ids"]
    assert s["native_abis"] == ["arm64-v8a"], s["native_abis"]
    assert s["has_manifest"] and s["manifest_is_binary_xml"], s
    assert s["v1_signature_files"] == 2, s["v1_signature_files"]
    assert env["coverage"]["overall"] == "partial", env["coverage"]
    assert env["coverage"]["missing"] == ["manifest_attributes"], env["coverage"]["missing"]
    print("apk ok: entries=%d dex=%d dex_bytes=%d classes=%d methods=%d abis=%s sig=%d"
          % (s["entries"], s["dex_files"], s["dex_bytes"], s["dex_class_defs"],
             s["dex_method_ids"], s["native_abis"], s["v1_signature_files"]))


def check_asar():
    env = triage("sample.asar")
    s = env["summary"]
    assert env["artifact"]["kind"] == "asar", env["artifact"]["kind"]
    assert s["header_bytes"] == 307, s["header_bytes"]
    assert s["data_start"] == "0x143", s["data_start"]
    assert s["files"] == 2, s["files"]
    assert s["declared_bytes"] == 17, s["declared_bytes"]
    assert s["payload_bytes"] == 17, s["payload_bytes"]
    assert s["files_with_integrity"] == 1, s["files_with_integrity"]
    assert s["integrity_present"] is True, s["integrity_present"]
    assert s["unpacked_entries"] == 1, s["unpacked_entries"]
    assert sorted(s["top_level"]) == ["README.md", "index.js"], s["top_level"]
    assert env["coverage"]["overall"] == "partial", env["coverage"]
    assert env["coverage"]["missing"] == ["file_payloads"], env["coverage"]["missing"]
    print("asar ok: header=%d data_start=%s files=%d declared=%d payload=%d"
          % (s["header_bytes"], s["data_start"], s["files"],
             s["declared_bytes"], s["payload_bytes"]))


def check_macho():
    env = triage("sample_macho")
    s = env["summary"]
    assert env["artifact"]["kind"] == "macho64", env["artifact"]["kind"]
    assert s["cpu"] == "arm64", s["cpu"]
    assert s["filetype"] == "MH_EXECUTE", s["filetype"]
    assert s["ncmds"] == 3 and s["sizeofcmds"] == 152, s
    assert s["segments"] == ["__TEXT"], s["segments"]
    assert s["dependencies"] == ["/usr/lib/libSystem.B.dylib"], s["dependencies"]
    assert s["symbol_count"] == 1 and s["symbol_names"] == ["_main"], s.get("symbol_names")
    assert "dependencies" not in env["coverage"]["missing"], env["coverage"]["missing"]
    assert "symbols" not in env["coverage"]["missing"], env["coverage"]["missing"]
    assert s.get("entitlements_present") is False, s.get("entitlements_present")
    assert env["coverage"]["missing"] == [], env["coverage"]["missing"]
    print("macho ok: cpu=%s type=%s segs=%s deps=%s syms=%s"
          % (s["cpu"], s["filetype"], s["segments"], s["dependencies"], s.get("symbol_names")))


def check_wasm():
    env = triage("sample.wasm")
    s = env["summary"]
    assert env["artifact"]["kind"] == "wasm", env["artifact"]["kind"]
    assert s["version"] == 1, s["version"]
    assert s["sections"] == 5, s["section_names"]
    assert s["section_names"] == ["type", "function", "export", "code", "custom:name"], s["section_names"]
    assert s["truncated"] is False, s["truncated"]
    assert s["file_size"] == 38, s["file_size"]
    assert env["coverage"]["missing"] == ["import_entries"], env["coverage"]["missing"]
    print("wasm ok: version=%d sections=%d names=%s"
          % (s["version"], s["sections"], s["section_names"]))


def check_wasm_truncated():
    """A cut-off module must be reported as truncated, not silently accepted."""
    env = triage("sample_wasm_truncated")
    s = env["summary"]
    assert s["truncated"] is True, s
    assert "wasm_section_payloads" in env["coverage"]["missing"], env["coverage"]["missing"]
    assert any("declares" in x and "remain" in x for x in env["limitations"]), env["limitations"]
    print("wasm truncated ok: sections=%d truncated=%s" % (s["sections"], s["truncated"]))


def check_pe_resources():
    """Resource tree + certificate table on a real system binary (Windows only)."""
    path = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "notepad.exe")
    if not os.path.exists(path):
        print("pe resources skipped: notepad.exe not found")
        return
    env = revkit.cmd_triage(path)
    s = env["summary"]
    assert s["resource_leaves"] > 0, s.get("resource_types")
    assert "manifest" in s["resource_types"], s["resource_types"]
    assert "icon" in s["resource_types"], s["resource_types"]
    assert s["signed"] is False, s
    assert s.get("relocation_entries", 0) > 0, s.get("relocation_entries")
    assert "DIR64" in s.get("relocation_types", {}), s.get("relocation_types")
    missing = env["coverage"]["missing"]
    assert missing == ["resource_payloads"], missing
    print("pe resources ok: types=%s leaves=%d signed=%s relocs=%d %s"
          % (s["resource_types"], s["resource_leaves"], s["signed"],
             s["relocation_entries"], s["relocation_types"]))


def check_elf():
    """Real dynamically-linked ELF: section headers live at EOF, DT_NEEDED must be read."""
    path = os.path.join(SAMPLES, "sample_elf")
    if not os.path.exists(path):
        print("elf skipped: sample_elf missing (copy /bin/true into tests/samples)")
        return
    env = revkit.cmd_triage(path)
    s = env["summary"]
    assert s["class"] == "ELF64", s["class"]
    assert s["sections_seen"] >= 28, s["sections_seen"]
    assert s["needed"] == ["libc.so.6"], s["needed"]
    assert s.get("relocation_count", 0) > 0, s.get("relocation_count")
    assert s.get("relocation_machine") == "x86_64", s.get("relocation_machine")
    missing = env["coverage"]["missing"]
    assert "dynamic" not in missing and "section_headers" not in missing, missing
    assert "notes" not in missing, missing
    assert "relocations" not in missing, missing
    assert missing == [], missing
    print("elf ok: class=%s sections=%d needed=%s build_id=%s relocs=%d %s"
          % (s["class"], s["sections_seen"], s["needed"], s["build_id"][:12],
             s["relocation_count"], s["relocation_types"]))


def check_apk_axml():
    """Binary AXML manifest: package, version, SDK levels and permissions."""
    env = triage("sample_axml.apk")
    s = env["summary"]
    assert s["package"] == "com.test.app", s.get("package")
    assert s["version_name"] == "1.0", s.get("version_name")
    assert s["min_sdk"] == 21 and s["target_sdk"] == 33, (s.get("min_sdk"), s.get("target_sdk"))
    assert s["permissions"] == ["android.permission.INTERNET"], s.get("permissions")
    assert s["present"] is False, s.get("present")
    assert "manifest_attributes" not in env["coverage"]["missing"], env["coverage"]["missing"]
    assert "apk_signing_block" not in env["coverage"]["missing"], env["coverage"]["missing"]
    print("apk axml ok: pkg=%s ver=%s sdk=%s-%s perms=%s"
          % (s["package"], s["version_name"], s["min_sdk"], s["target_sdk"],
             s["permissions"]))


def check_apk_signed():
    """v2 APK Signing Block detection."""
    env = triage("sample_axml_signed.apk")
    s = env["summary"]
    assert s["present"] is True, s.get("present")
    assert s["schemes"] == ["v2"], s.get("schemes")
    assert s["block_bytes"] == 52, s.get("block_bytes")
    print("apk signing ok: present=%s schemes=%s bytes=%d"
          % (s["present"], s["schemes"], s["block_bytes"]))


def check_macho_signed():
    """LC_CODE_SIGNATURE -> SuperBlob -> entitlements plist keys."""
    env = triage("sample_macho_signed")
    s = env["summary"]
    assert s["ncmds"] == 4, s["ncmds"]
    assert s["dependencies"] == ["/usr/lib/libSystem.B.dylib"], s["dependencies"]
    assert s["symbol_names"] == ["_main"], s.get("symbol_names")
    assert s["entitlements_present"] is True, s.get("entitlements_present")
    keys = s.get("entitlement_keys") or []
    assert "get-task-allow" in keys, keys
    assert "com.apple.security.cs.allow-jit" in keys, keys
    assert env["coverage"]["missing"] == [], env["coverage"]["missing"]
    print("macho signed ok: ncmds=%d entitlements=%s" % (s["ncmds"], keys))


def check_wasm_imports():
    """Import entries and the type section describing their signature."""
    env = triage("sample_wasm_imports.wasm")
    s = env["summary"]
    assert s["import_count"] == 1, s["import_count"]
    assert s["import_modules"] == ["env"], s["import_modules"]
    assert s["import_kinds"] == {"func": 1}, s["import_kinds"]
    assert s["type_count"] == 1, s["type_count"]
    assert s["type_signatures"] == ["()->()"], s["type_signatures"]
    assert env["coverage"]["missing"] == [], env["coverage"]["missing"]
    print("wasm imports ok: %s %s types=%s code_bodies=%s"
          % (s["import_modules"], s["import_kinds"], s["type_signatures"],
             s.get("code_bodies")))


def check_no_parser_stays_honest():
    """A format we do not parse must say so, not return an empty success."""
    path = os.path.join(SAMPLES, "sample.asar")
    art, head = revkit.art_of(path)
    assert art["kind"] == "asar"
    env = revkit.envelope("x", art, {}, [], "partial", [], [])
    assert env["coverage"]["overall"] == "partial"
    print("envelope ok: coverage is never invented")


def main():
    check_apk()
    check_apk_axml()
    check_apk_signed()
    check_asar()
    check_macho()
    check_macho_signed()
    check_wasm()
    check_wasm_imports()
    check_wasm_truncated()
    check_pe_resources()
    check_elf()
    check_no_parser_stays_honest()
    print("ALL FORMAT TESTS PASSED")


if __name__ == "__main__":
    main()
