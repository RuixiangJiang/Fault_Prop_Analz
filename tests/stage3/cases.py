"""Test data for stage 3.

snippets/*.s   one small program per file; its header ('@' comment lines) gives the
               Stage-1 runs (the faults), the input domain, and the expected result:

    @ <what it shows>
    @ stage1: <stage-1 CLI arguments>        one Stage-1 run per line (Stage 2 merges them)
    @ domain: <domain JSON on one line>      valid inputs (see the Stage 3 README)
    @ stage3: <stage-3 CLI arguments>        optional (--inputs 40, --entry ...)
    @ benign: <address> <v1,v2,...>          expected benign set of a monitor point
                                             (NZCV letters, upper case = set; one line
                                             for every monitor point)
    @ unconfirmed: <address> <v1,...>        its values that depend on an unknown value
                                             (default: none, the set is exact)
    @ expect: <text>                         must appear in the Stage-3 report
    @ json: <Python expression over d>       must hold for the Stage-3 JSON d
    @ campaign: <Python expression over d>   must hold for the JSON of the run with checks
                                             and campaign (concrete tests only)
    @ error: <text>                          Stage 3 must stop with this error (exit 2)
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

SNIPPET_DIR = Path(__file__).resolve().parent / "snippets"
KEYS = ("stage1", "domain", "stage3", "benign", "unconfirmed", "expect", "json", "campaign",
        "error")


def parse_nzcv(text: str) -> int:
    t = text.strip()
    assert len(t) == 4 and t.lower() == "nzcv", text
    return sum(8 >> i for i, c in enumerate(t) if c.isupper())


@dataclass
class Snippet:
    name: str
    path: Path
    src: str
    desc: str = ""
    stage1: list[list[str]] = field(default_factory=list)
    domain: dict = field(default_factory=dict)
    stage3: list[str] = field(default_factory=list)
    benign: dict[int, set[int]] = field(default_factory=dict)
    unconfirmed: dict[int, set[int]] = field(default_factory=dict)
    expect: list[str] = field(default_factory=list)
    json: list[str] = field(default_factory=list)
    campaign: list[str] = field(default_factory=list)
    error: str = ""


def load_snippet(path: Path) -> Snippet:
    text = path.read_text()
    s = Snippet(path.stem, path, text)
    for line in text.splitlines():
        if not line.startswith("@ "):
            continue
        key, sep, val = line[2:].partition(": ")
        if not sep or key not in KEYS:
            if not s.desc:
                s.desc = line[2:]
            continue
        if key == "stage1":
            s.stage1.append(val.split())
        elif key == "stage3":
            s.stage3 = val.split()
        elif key == "domain":
            s.domain = json.loads(val)
        elif key in ("benign", "unconfirmed"):
            a, vals = val.split(None, 1)
            getattr(s, key)[int(a, 16)] = {parse_nzcv(v) for v in vals.split(",")}
        elif key == "error":
            s.error = val
        else:
            getattr(s, key).append(val)
    return s


SNIPPETS: dict[str, Snippet] = {p.stem: load_snippet(p) for p in sorted(SNIPPET_DIR.glob("*.s"))}
