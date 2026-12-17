"""Test data for stage 3.

snippets/*.s   one small program per file; its header ('@' comment lines) gives the
               Stage-1 runs (the faults), the input domain, and the expected result:

    @ <what it shows>
    @ stage1: <stage-1 CLI arguments>        one Stage-1 run per line (Stage 2 merges them)
    @ domain: <domain JSON on one line>      valid inputs (see the Stage 3 README)
    @ stage3: <stage-3 CLI arguments>        optional (--inputs 40, --fault-models ...)
    @ invariant: <point> <reg> <signed lo> <signed hi> <unsigned lo> <unsigned hi>
                 <mask>=<value> [| <relation>; <relation> ...]
                                             expected invariant of a candidate register,
                                             derived by hand from the domain: intervals,
                                             the known bits the intervals do not imply,
                                             and the relations as the report writes them
                                             (one line for every candidate register)
    @ expect: <text>                         must appear in the Stage-3 report
    @ json: <Python expression over d>       must hold for the Stage-3 JSON d
    @ campaign: <Python expression over d>   must hold for the JSON of the run with the
                                             campaign (concrete tests only)
    @ error: <text>                          Stage 3 must stop with this error (exit 2)
    @ campaign-error: <text>                 the run with the campaign must stop with this
                                             error (exit 2; the static analysis succeeds)
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

SNIPPET_DIR = Path(__file__).resolve().parent / "snippets"
KEYS = ("stage1", "domain", "stage3", "invariant", "expect", "json", "campaign", "error",
        "campaign-error")


def parse_invariant(text: str) -> tuple[tuple[int, str], tuple]:
    """'<point> <reg> slo shi ulo uhi mask=value [| rel; rel]' -> (key, value)."""
    head, _, rels = text.partition("|")
    f = head.split()
    assert len(f) == 7, text
    mask, value = (int(x, 0) for x in f[6].split("="))
    key = (int(f[0], 0), f[1])
    return key, (int(f[2], 0), int(f[3], 0), int(f[4], 0), int(f[5], 0), mask, value,
                 tuple(sorted(r.strip() for r in rels.split(";") if r.strip())))


def invariant_of(iv: dict) -> tuple:
    """The same tuple from an invariant of the Stage-3 JSON."""
    own = iv["known_mask"] & ~iv["implied_mask"]
    rels = [f"bit {i} {'=' if eq else '!='} bit {j}" for i, j, eq in iv["bit_relations"]]
    rels += [r["text"] for r in iv["relations"]]
    return (iv["signed"][0], iv["signed"][1], iv["unsigned"][0], iv["unsigned"][1], own,
            iv["known_value"] & own, tuple(sorted(rels)))


@dataclass
class Snippet:
    name: str
    path: Path
    src: str
    desc: str = ""
    stage1: list[list[str]] = field(default_factory=list)
    domain: dict = field(default_factory=dict)
    stage3: list[str] = field(default_factory=list)
    invariants: dict = field(default_factory=dict)
    expect: list[str] = field(default_factory=list)
    json: list[str] = field(default_factory=list)
    campaign: list[str] = field(default_factory=list)
    error: str = ""
    campaign_error: str = ""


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
        elif key == "invariant":
            k, v = parse_invariant(val)
            s.invariants[k] = v
        elif key == "error":
            s.error = val
        elif key == "campaign-error":
            s.campaign_error = val
        else:
            getattr(s, key).append(val)
    return s


SNIPPETS: dict[str, Snippet] = {p.stem: load_snippet(p) for p in sorted(SNIPPET_DIR.glob("*.s"))}
