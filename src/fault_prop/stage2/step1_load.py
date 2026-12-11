"""Step 1 - read the Stage-1 results and merge them.

Input: one or more Stage-1 JSON files (python -m fault_prop.stage1 ... --json s1.json),
one per fault, all for the same listing. A JSON holds the whole program (address,
bytes, text, function of every instruction), so Stage 2 needs no listing.

Checks and merge rules
    program   every file must list the same instructions (address and bytes)
    scope     every file must have the same --scope and --region, or Stage 2 is given
              them on its command line (they decide flag liveness)
    alias     --noalias is used for the fault-free analysis only if every file used
              it (it can change which targets an indirect jump resolves to)
    entries   union of the --entry addresses (files from an older Stage 1 do not
              record them: pass them to Stage 2 with --entry)
    candidates  union over the faults of S1_region_candidates (S1 by propagation or
              by observation, inside --region); per candidate, which faults
              propagate to it and which flags each fault makes differ in its s-form
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..stage1.step1_listing import Insn


class Stage2Error(Exception):
    pass


@dataclass
class Fault:
    label: str                    # '0x2a:data' / '0xe:regs:r3' / '...:noalias'
    addr: int
    text: str
    model: str
    seed_regs: tuple[str, ...]
    noalias: bool
    reachable: bool
    source: str                   # file name
    scope: str = "function"       # --scope / --region of the Stage-1 run
    region: tuple[int, int] | None = None
    propagation: set[int] = field(default_factory=set)               # addresses
    observation: dict[int, list[str]] = field(default_factory=dict)  # address -> flags
    candidates: list[int] = field(default_factory=list)              # addresses
    verdicts: dict[int, str] = field(default_factory=dict)           # Stage-1 conversion verdict


@dataclass
class Stage1Input:
    insns: list[Insn]
    faults: list[Fault]
    scope: str
    region: tuple[int, int] | None
    noalias: bool
    entries: tuple[int, ...]
    candidates: list[int]         # addresses, program order
    sources: list[str]
    warnings: list[str] = field(default_factory=list)


def fault_label(addr: int, model: str, seed_regs, noalias: bool) -> str:
    return (f"{addr:#x}:{model}" + (f":{','.join(seed_regs)}" if seed_regs else "")
            + (":noalias" if noalias else ""))


def rebuild_insns(records: list[dict]) -> list[Insn]:
    """Instructions of a Stage-1 (or Stage-2) JSON -> list[Insn], as Stage 1 had them."""
    out = []
    for k, r in enumerate(records):
        mnem, _, ops = r["text"].partition(" ")
        out.append(Insn(k, r["addr"], bytes.fromhex(r["bytes"]), mnem, ops.strip(),
                        r.get("func"), r.get("user_addr")))
    return out


def _region(v):
    return tuple(v) if v else None


def load_stage1(paths: list[str], scope: str | None = None,
                region: tuple[int, int] | None = None, entries: tuple[int, ...] = (),
                region_given: bool = False) -> Stage1Input:
    """scope / region / entries from the command line override or extend the files'.
    region_given: --region was passed (region None then means 'whole listing')."""
    if not paths:
        raise Stage2Error("no Stage-1 JSON given")
    docs = []
    for p in paths:
        try:
            with open(p) as fh:
                d = json.load(fh)
        except (OSError, ValueError) as e:
            raise Stage2Error(f"{p}: cannot read JSON ({e})")
        if d.get("stage") != 1 or "instructions" not in d:
            raise Stage2Error(f"{p}: not a Stage-1 JSON (python -m fault_prop.stage1 ... --json)")
        docs.append((p, d))

    p0, d0 = docs[0]
    prog = [(r["addr"], r["bytes"]) for r in d0["instructions"]]
    warnings: list[str] = []
    for p, d in docs[1:]:
        other = [(r["addr"], r["bytes"]) for r in d["instructions"]]
        if other != prog:
            diff = next((a for a, b in zip(prog, other) if a != b), None)
            where = f" (first difference at {diff[0]:#x})" if diff else \
                f" ({len(prog)} vs {len(other)} instructions)"
            raise Stage2Error(f"{p} and {p0} describe different programs{where}")

    if scope is None:
        scopes = {d["scope"] for _, d in docs}
        if len(scopes) > 1:
            raise Stage2Error(f"the files were made with different --scope ({', '.join(sorted(scopes))}); "
                              "pass --scope to Stage 2")
        scope = scopes.pop()
    if not region_given:
        regions = {_region(d["region"]) for _, d in docs}
        if len(regions) > 1:
            raise Stage2Error("the files were made with different --region; pass --region to Stage 2")
        region = regions.pop()

    noalias_all = all(d["noalias"] for _, d in docs)
    if not noalias_all and any(d["noalias"] for _, d in docs):
        warnings.append("some Stage-1 files used --noalias and some did not: the fault-free "
                        "analysis uses the conservative alias model")
    ents = set(a & ~1 for a in entries)
    for p, d in docs:
        if "entries" in d:
            ents |= set(d["entries"])
        elif not entries:
            warnings.append(f"{p} does not record its --entry addresses (older Stage 1): if "
                            "Stage 1 was run with --entry, pass the same addresses with --entry")

    insns = rebuild_insns(d0["instructions"])
    addrs = [i.addr for i in insns]
    in_region = (lambda a: True) if region is None else (lambda a: region[0] <= a <= region[1])
    faults: list[Fault] = []
    seen: dict[str, str] = {}
    for p, d in docs:
        f = d["fault"]
        lab = fault_label(f["addr"], f["model"], f.get("seed_regs", []), d["noalias"])
        if lab in seen:
            warnings.append(f"{p}: same fault as {seen[lab]} ({lab}); used once")
            continue
        seen[lab] = p
        flt = Fault(lab, f["addr"], f["text"], f["model"], tuple(f.get("seed_regs", [])),
                    d["noalias"], d.get("fault_reachable", True), p, d["scope"],
                    _region(d["region"]))
        recs = d["instructions"]
        flt.propagation = {recs[k]["addr"] for k in d.get("S1_propagation", [])}
        for k in d.get("S1_observation", []):
            o = recs[k].get("s1_observation") or {}
            flt.observation[recs[k]["addr"]] = list(o.get("flags", []))
        cands = d.get("S1_candidates", d.get("S1", []))
        flt.candidates = [recs[k]["addr"] for k in cands if in_region(recs[k]["addr"])]
        for r in recs:
            if r.get("conversion"):
                flt.verdicts[r["addr"]] = r["conversion"]["verdict"]
        if not flt.reachable:
            warnings.append(f"fault {lab} ({p}) is not reachable from an entry point: it "
                            "contributes no candidates")
        faults.append(flt)

    union = set()
    for flt in faults:
        union |= set(flt.candidates)
    cands = [a for a in addrs if a in union]
    return Stage1Input(insns, faults, scope, region, noalias_all, tuple(sorted(ents)), cands,
                       [p for p, _ in docs], warnings)
