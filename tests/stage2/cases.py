"""Test data for stage 2.

snippets/*.s   one small program per file, with its expected Stage-2 result in a
               header of '@' comment lines (GNU as comments, so the file assembles):

    @ <what it shows>
    @ stage1: <stage-1 CLI arguments>        one Stage-1 run (and JSON) per line
    @ stage2: <stage-2 CLI arguments>        optional (--scope, --observing-only, ...)
    @ decision: <address> <DECISION>         expected decision (repeatable; every decided
                                             instruction must be listed)
    @ expect: <text>                         must appear in the Stage-2 report (repeatable)
    @ json: <Python expression over d>       must hold for the Stage-2 JSON d (repeatable)
    @ validate: <VERDICT> [checker args]     one run of the Unicorn checker and its verdict
                                             (repeatable; default: one random run, PASS)
    @ verdict: <text>                        must appear in the checker output (repeatable)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

SNIPPET_DIR = Path(__file__).resolve().parent / "snippets"


@dataclass
class Snippet:
    name: str
    path: Path
    src: str
    desc: str = ""
    stage1: list[list[str]] = field(default_factory=list)
    stage2: list[str] = field(default_factory=list)
    decision: dict[int, str] = field(default_factory=dict)
    expect: list[str] = field(default_factory=list)
    json: list[str] = field(default_factory=list)
    validate: list[tuple[str, list[str]]] = field(default_factory=list)
    verdict: list[str] = field(default_factory=list)


def load_snippet(path: Path) -> Snippet:
    text = path.read_text()
    s = Snippet(path.stem, path, text)
    for line in text.splitlines():
        if not line.startswith("@ "):
            continue
        key, sep, val = line[2:].partition(": ")
        if not sep or key not in ("stage1", "stage2", "decision", "expect", "json", "validate",
                                  "verdict"):
            if not s.desc:
                s.desc = line[2:]
            continue
        if key == "stage1":
            s.stage1.append(val.split())
        elif key == "stage2":
            s.stage2 = val.split()
        elif key == "decision":
            a, d = val.split()
            s.decision[int(a, 16)] = d
        elif key in ("expect", "json", "verdict"):
            getattr(s, key).append(val)
        elif key == "validate":
            verdict, *args = val.split()
            s.validate.append((verdict, args))
    if not s.validate:
        s.validate = [("PASS", [])]
    return s


SNIPPETS: dict[str, Snippet] = {p.stem: load_snippet(p) for p in sorted(SNIPPET_DIR.glob("*.s"))}
