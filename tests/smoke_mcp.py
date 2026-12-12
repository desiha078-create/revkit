#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Smoke test for revkit_mcp.py: drives the server over stdio like a real client."""
import json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SERVER = os.path.join(ROOT, "revkit_mcp.py")
TARGET = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "notepad.exe")


def run(messages):
    p = subprocess.Popen([sys.executable, SERVER], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    payload = "".join(json.dumps(m) + "\n" for m in messages).encode("utf-8")
    out, err = p.communicate(payload, timeout=120)
    lines = [l for l in out.decode("utf-8", "replace").splitlines() if l.strip()]
    return [json.loads(l) for l in lines], err.decode("utf-8", "replace")


def main():
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "revkit_hash", "arguments": {"path": TARGET}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "revkit_triage", "arguments": {"path": TARGET}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
         "params": {"name": "revkit_triage", "arguments": {"path": "does-not-exist.bin"}}},
    ]
    res, err = run(msgs)
    by_id = {r.get("id"): r for r in res}

    init = by_id[1]["result"]
    assert init["protocolVersion"] and "tools" in init["capabilities"], init
    print("initialize ok: %s protocol=%s" % (init["serverInfo"]["name"], init["protocolVersion"]))

    tools = by_id[2]["result"]["tools"]
    names = sorted(t["name"] for t in tools)
    assert "revkit_triage" in names and "revkit_disasm" in names and len(tools) == 7, names
    for t in tools:
        assert t["inputSchema"]["type"] == "object", t["name"]
        assert t.get("outputSchema", {}).get("required"), t["name"]
        assert "coverage" in t["outputSchema"]["properties"], t["name"]
    print("tools/list ok: %d tools -> %s" % (len(tools), ", ".join(names)))

    h = json.loads(by_id[3]["result"]["content"][0]["text"])
    assert h["schema"] == "revkit/1" and h["artifact"]["kind"] == "pe", h["summary"]
    print("revkit_hash ok: kind=%s sha256=%s..." % (h["artifact"]["kind"], h["artifact"]["sha256"][:12]))

    t = json.loads(by_id[4]["result"]["content"][0]["text"])
    imps = [o["value"]["dll"] for o in t["observations"] if o["kind"] == "pe.import"]
    assert t["coverage"]["overall"] == "partial", t["coverage"]
    assert len(imps) > 10, len(imps)
    print("revkit_triage ok: %d DLLs, coverage=%s missing=%s"
          % (len(imps), t["coverage"]["overall"], t["coverage"]["missing"]))

    bad = by_id[5]["result"]
    assert bad.get("isError") is True and "no such file" in bad["content"][0]["text"], bad
    print("error path ok: isError=True")

    if err.strip():
        print("stderr: %s" % err.strip().splitlines()[0])
    print("ALL MCP SMOKE TESTS PASSED")


if __name__ == "__main__":
    main()
