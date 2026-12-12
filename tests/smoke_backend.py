#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Backend dispatch test: proves that when a backend IS present, revkit calls it,
parses its output, and reports coverage=partial - not just the graceful fallback.

We fabricate a fake `rizin` / `objdump` on PATH for the duration of this test.
"""
import os, sys, tempfile, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
import revkit  # noqa: E402

TARGET = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "notepad.exe")

FAKE_RIZIN = """@echo off
echo 0x00401000      push rbp
echo 0x00401001      mov rbp, rsp
echo 0x00401004      sub rsp, 0x28
echo 0x00401008      call 0x00401100
"""

FAKE_OBJDUMP = """@echo off
echo   140001000:\t48 83 ec 28          \tsub    rsp,0x28
echo   140001004:\t48 8b 05 00 00 00 00 \tmov    rax,QWORD PTR [rip+0x0]
"""


def write(path, text):
    with open(path, "w", encoding="ascii", newline="\r\n") as f:
        f.write(text)


def main():
    tmp = tempfile.mkdtemp(prefix="revkit_fake_backend_")
    write(os.path.join(tmp, "rizin.bat"), FAKE_RIZIN)
    write(os.path.join(tmp, "objdump.bat"), FAKE_OBJDUMP)
    old_path = os.environ.get("PATH", "")
    os.environ["PATH"] = tmp + os.pathsep + old_path
    try:
        # 1) auto detection must now find a backend
        name, exe = revkit._pick_backend("auto")
        assert name == "rizin", "expected rizin first, got %r" % (name,)
        print("backend pick ok: %s -> %s" % (name, os.path.basename(exe)))

        # 2) rizin path: call + parse
        env = revkit.cmd_disasm(TARGET, backend="auto", count=10)
        insns = [o for o in env["observations"] if o["kind"] == "insn"]
        assert env["summary"]["backend"] == "rizin", env["summary"]
        assert env["coverage"]["overall"] == "partial", env["coverage"]
        assert len(insns) == 4, [i["value"] for i in insns]
        assert "push rbp" in insns[0]["value"], insns[0]
        print("rizin path ok: %d insns, coverage=%s, first=%r"
              % (len(insns), env["coverage"]["overall"], insns[0]["value"]))

        # 3) explicit objdump backend: different parser, different format
        env2 = revkit.cmd_disasm(TARGET, backend="objdump", count=10)
        insns2 = [o for o in env2["observations"] if o["kind"] == "insn"]
        assert env2["summary"]["backend"] == "objdump", env2["summary"]
        assert len(insns2) == 2, [i["value"] for i in insns2]
        assert insns2[0]["at"] == "0x140001000", insns2[0]
        print("objdump path ok: %d insns, first at=%s value=%r"
              % (len(insns2), insns2[0]["at"], insns2[0]["value"]))

        # 4) explicit backend that does not exist must not fall back silently
        env3 = revkit.cmd_disasm(TARGET, backend="ghidra_cli", count=5)
        assert env3["summary"]["backend"] is None, env3["summary"]
        assert env3["coverage"]["overall"] == "unknown", env3["coverage"]
        print("explicit-missing ok: coverage=%s" % env3["coverage"]["overall"])
    finally:
        os.environ["PATH"] = old_path
        shutil.rmtree(tmp, ignore_errors=True)

    print("ALL BACKEND TESTS PASSED")


if __name__ == "__main__":
    main()
