#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""revkit MCP server - exposes revkit as agent tools over stdio.

Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout.
Nothing except JSON-RPC is ever written to stdout; diagnostics go to stderr.

Tools are thin wrappers over revkit.py, so every result keeps the same
`revkit/1` envelope: schema, summary, observations, coverage (with .missing),
limitations, next_probes. An agent that calls these tools learns what was
*not* parsed, not just what was.
"""
import sys, os, json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import revkit

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "revkit", "version": "1.0.0"}

# Every tool returns the same envelope, so clients can validate results structurally
# instead of parsing prose. `coverage.overall` is the field that matters most.
ENVELOPE_SCHEMA = {
    "type": "object",
    "properties": {
        "schema": {"type": "string", "const": "revkit/1"},
        "tool": {"type": "string"},
        "artifact": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "size": {"type": "integer"},
                "sha256": {"type": ["string", "null"]},
                "kind": {"type": "string"},
            },
            "required": ["path", "size", "kind"],
        },
        "summary": {"type": "object"},
        "observations": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string"},
                    "at": {"type": "string"},
                    "value": {},
                },
                "required": ["kind", "value"],
            },
        },
        "coverage": {
            "type": "object",
            "properties": {
                "overall": {"type": "string", "enum": ["complete", "partial", "unknown"]},
                "missing": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["overall", "missing"],
        },
        "limitations": {"type": "array", "items": {"type": "string"}},
        "next_probes": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["schema", "tool", "artifact", "summary", "coverage",
                 "limitations", "next_probes"],
}

_PATH = {"type": "string", "description": "Absolute or relative path to the artifact under analysis."}


def tool_defs():
    return [
        {
            "name": "revkit_detect",
            "description": "List reverse-engineering tools available on this machine (rizin, ghidra, frida, objdump, jadx, upx, ...) with resolved paths and versions. Call this first to know which backends exist before planning deeper analysis.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        },
        {
            "name": "revkit_hash",
            "description": "Identify an artifact: sha256, size, and format sniff (pe / elf32 / elf64 / macho / zip / apk / asar-app / wasm). Cheapest first probe; use it before anything else on an unknown file.",
            "inputSchema": {
                "type": "object",
                "properties": {"path": _PATH},
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "revkit_triage",
            "description": "One-shot profile of a binary: format, architecture, image base, entry point, sections, head entropy, and (for PE) the import table with per-DLL function names. Returns coverage.missing listing what was NOT parsed. This is the default 'what is this file' call.",
            "inputSchema": {
                "type": "object",
                "properties": {"path": _PATH},
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "revkit_strings",
            "description": "Extract printable ASCII strings with their file offsets. Use min_length to cut noise and limit to bound the response size.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": _PATH,
                    "min_length": {"type": "integer", "minimum": 4, "maximum": 64, "default": 6},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 200},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "revkit_pe",
            "description": "Parse PE headers, section table, and the import table of a Windows binary. Reports limitations explicitly (resources, digital signature, relocations are not parsed yet).",
            "inputSchema": {
                "type": "object",
                "properties": {"path": _PATH},
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "revkit_elf",
            "description": "Parse ELF headers, section table, and the symbol table of a Linux binary. Missing symbol tables (stripped binaries) are reported as coverage.missing, not as an empty result.",
            "inputSchema": {
                "type": "object",
                "properties": {"path": _PATH},
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "revkit_disasm",
            "description": "Disassemble a binary through an external backend (rizin, r2, or objdump), whichever is installed. If none is installed the result is coverage.overall='unknown' with an explicit 'disassembly was not attempted' limitation - never a fabricated success. Use revkit_detect first to see which backends exist.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": _PATH,
                    "backend": {"type": "string", "enum": ["auto", "rizin", "r2", "objdump"], "default": "auto"},
                    "count": {"type": "integer", "minimum": 1, "maximum": 500, "default": 40},
                    "start": {"type": "string", "description": "Hex VA (e.g. 0x140001000) or a symbol name understood by rizin."},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
    ]


def _need_path(args):
    p = args.get("path")
    if not isinstance(p, str) or not p.strip():
        raise ValueError("argument 'path' is required and must be a non-empty string")
    p = os.path.expanduser(p)
    if not os.path.exists(p):
        raise FileNotFoundError("no such file: %s" % p)
    if not os.path.isfile(p):
        raise ValueError("not a regular file: %s" % p)
    return p


def call_tool(name, args):
    """Execute one revkit command and return its envelope dict."""
    if name == "revkit_detect":
        return revkit.cmd_detect()
    if name == "revkit_hash":
        art, _ = revkit.art_of(_need_path(args))
        return revkit.envelope("revkit hash", art,
                               {"sha256": art["sha256"], "kind": art["kind"]},
                               [], "complete", [], ["revkit_triage"])
    if name == "revkit_triage":
        return revkit.cmd_triage(_need_path(args))
    if name == "revkit_strings":
        p = _need_path(args)
        minlen = int(args.get("min_length", 6))
        limit = int(args.get("limit", 200))
        return revkit.cmd_strings(p, minlen, limit)
    if name in ("revkit_pe", "revkit_elf"):
        p = _need_path(args)
        art, head = revkit.art_of(p)
        parser = revkit.parse_pe if name == "revkit_pe" else revkit.parse_elf
        summary, lim, miss, obs = parser(p, head)
        env = revkit.envelope(name.replace("_", " "), art, summary or {"error": "unparsed"},
                              obs, "partial" if miss else "complete", lim,
                              ["revkit_strings", "revkit_triage"])
        env["coverage"]["missing"] = list(dict.fromkeys(miss))
        return env
    if name == "revkit_disasm":
        return revkit.cmd_disasm(_need_path(args),
                                 backend=str(args.get("backend", "auto")),
                                 count=int(args.get("count", 40)),
                                 start=args.get("start"))
    raise ValueError("unknown tool: %s" % name)


def handle(msg):
    method = msg.get("method")
    mid = msg.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": SERVER_INFO}}
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        tools = tool_defs()
        for t in tools:
            t.setdefault("outputSchema", ENVELOPE_SCHEMA)
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": tools}}
    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            payload = call_tool(name, args)
            text = json.dumps(payload, ensure_ascii=False, indent=2)
            return {"jsonrpc": "2.0", "id": mid,
                    "result": {"content": [{"type": "text", "text": text}]}}
        except Exception as exc:
            sys.stderr.write("revkit_mcp tool error: %s\n" % exc)
            return {"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text", "text": "ERROR: %s" % exc}],
                "isError": True}}
    if mid is None:
        return None
    return {"jsonrpc": "2.0", "id": mid,
            "error": {"code": -32601, "message": "method not found: %s" % method}}


def main():
    try:
        sys.stdin.reconfigure(encoding="utf-8")
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            sys.stderr.write("revkit_mcp: invalid JSON line ignored\n")
            continue
        out = handle(msg)
        if out is not None:
            sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
