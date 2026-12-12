# Why every binary parser should tell you what it failed to parse

A binary parser that returns an empty list is lying to you, and it doesn't even
know it.

Consider three answers to "what does this ELF depend on?":

```
DT_NEEDED: [libc.so.6]      # the file has one dependency
DT_NEEDED: []               # the file has no dependencies... or the parse failed
(no answer at all)          # the parser crashed
```

Only the first one is information. The second is indistinguishable from "I
stopped reading after byte 4096", and if you're an agent or a script, you cannot
tell the difference. You will act on it anyway.

This is the failure mode I kept hitting, so revkit is built around avoiding it.

## A real example, from this project

The first version of the ELF parser read the 4 KiB sniff buffer and looked for
the section header table inside it. Real ELF files put that table at the **end**
of the file. On a perfectly normal, unstripped `/bin/true` it reported:

```json
{ "coverage": { "overall": "partial", "missing": ["section_headers"] },
  "limitations": ["section headers not present in first 4096 bytes or stripped"] }`
```

That message is technically true and completely misleading: the sections were
right there, 43 KB further down the file. A human would have noticed the absurdity
("this binary can't be stripped, it's from a clean install"). A script would not.
It would simply report `sections: 0`.

The fix was to read the whole image (bounded to 16 MiB). The interesting part is
not the fix, it's that the parser **knew it had looked and not found something**,
and said so. A parser that just returned `sections: []` would still be broken
today.

## Three rules that follow

**1. Coverage is part of the result, not metadata.**

Every revkit response carries:

```json
"coverage": { "overall": "partial", "missing": ["resource_payloads", "relocations"] }
```

`overall` is one of `complete`, `partial`, `unknown`. It is never inferred from
"the call returned". If a disassembler isn't installed, coverage is `unknown` and
the limitation reads *"disassembly was not attempted"* — not an empty instruction
list.

**2. Absence must be a positive claim.**

"Signed: false" and "signing block absent" are useful answers. "Signed: null"
means the parser didn't get far enough to know. These must not share a field.
revkit keeps them separate: `entitlements_present: false` (unsigned, and here is
why) versus `None` (could not determine).

**3. Say what to do next.**

Each response ends with `next_probes`, concrete commands. An agent should not have
to guess its next move from prose.

## What this costs

Honesty is not free:

- You need a `missing` vocabulary that stays stable across formats. That's a
  schema commitment: fields get added, never renamed.
- You have to test the *unhappy* paths explicitly. revkit ships a deliberately
  truncated WASM module whose only purpose is to prove that a cut-off section is
  reported as `truncated: true` rather than parsed into nonsense.
- You will report "partial" a lot, and that feels worse than reporting nothing.

## Where revkit itself falls short

To apply the rule to this project: ELF, Mach-O, APK and WASM reach
`coverage.missing: []` on well-formed input. PE and ASAR each keep one declared
gap — resource payloads and archived file bodies. Those are content decoding, not
structure, and revkit says so in every PE/ASAR response instead of quietly
pretending the index is the content.

That's the whole idea. A tool that admits its blind spots is worth more than a
tool that is confidently wrong, because you can finally tell which one you're
holding.
