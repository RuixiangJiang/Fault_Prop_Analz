"""Step 1 - read the Stage-1 results, merge them, and run Stage 1 again.

Input: one or more Stage-1 JSON files (python -m fault_prop.stage1 ... --json s1.json),
one per fault, all for the same listing. A JSON holds the whole program (address,
bytes, text, function of every instruction), so Stage 2 needs no listing.

Checks and merge rules
    program   every file must list the same instructions (address, bytes and function
              symbol: the symbols are entry points of the CFG)
    scope     every file must have the same --scope and --region, or Stage 2 is given
              them on its command line (they decide flag liveness)
    alias     --noalias is used for the fault-free analysis only if every file used
              it (it can change which targets an indirect jump resolves to)
    entries   union of the --entry addresses of all files (files from an older
              Stage 1 do not record them: pass them to Stage 2 with --entry)
    faults    one per address, model, registers and alias model; files that differ
              only in their entry points describe the same fault

Stage 1 is then run again for every fault, with the merged entry points and Stage 2's
scope and region, so that every fault is analysed on the same control-flow graph as
the rest of Stage 2. A file made with fewer entry points can miss candidates (a fault
site reachable only from an --entry of another file); the report says where the
rerun differs from a file.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..stage1.step1_listing import Insn
from ..stage1.step2_lift import Lifted
from ..stage1.step3_cfg import CFG
from ..stage1.step5_slice import run_slice
from ..stage1.step6_report import (conversion_check, flag_table, s1, s1_candidates,
                                   s_observation)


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
    sources: list[str] = field(default_factory=list)                  # file names
    file_entries: dict[str, list[int] | None] = field(default_factory=dict)
    file_candidates: dict[str, list[int]] = field(default_factory=dict)
    # Stage 1 rerun on the original program (step 1)
    reachable: bool = True
    propagation: set[int] = field(default_factory=set)               # addresses
    observation: dict[int, list[str]] = field(default_factory=dict)  # address -> flags
    candidates: list[int] = field(default_factory=list)              # addresses, in region
    verdicts: dict[int, str] = field(default_factory=dict)           # Stage-1 conversion verdict
    affected: list[int] = field(default_factory=list)                # addresses
    # Stage 1 rerun on the patched program (step 6)
    patched_reachable: bool = True
    patched_affected: list[int] = field(default_factory=list)

    @property
    def source(self) -> str:
        return self.sources[0]


@dataclass
class Stage1Input:
    insns: list[Insn]
    faults: list[Fault]
    scope: str
    region: tuple[int, int] | None
    noalias: bool
    entries: tuple[int, ...]
    sources: list[str]
    warnings: list[str] = field(default_factory=list)

    @property
    def candidates(self) -> list[int]:
        """Union of the faults' S1 candidates (addresses, program order)."""
        union = set()
        for f in self.faults:
            union |= set(f.candidates)
        return [i.addr for i in self.insns if i.addr in union]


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


def _hexes(addrs) -> str:
    return "{" + ", ".join(f"{a:#x}" for a in sorted(addrs)) + "}"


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
    # the function symbols belong to the program: they are entry points of the CFG
    prog = [(r["addr"], r["bytes"], r.get("func")) for r in d0["instructions"]]
    warnings: list[str] = []
    for p, d in docs[1:]:
        other = [(r["addr"], r["bytes"], r.get("func")) for r in d["instructions"]]
        if other != prog:
            diff = next(((a, b) for a, b in zip(prog, other) if a != b), None)
            if diff is None:
                where = f" ({len(prog)} vs {len(other)} instructions)"
            elif diff[0][:2] == diff[1][:2]:
                where = (f" (function symbol at {diff[0][0]:#x}: {diff[1][2]!r} in {p}, "
                         f"{diff[0][2]!r} in {p0})")
            else:
                where = f" (first difference at {diff[0][0]:#x})"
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

    in_region = (lambda a: True) if region is None else (lambda a: region[0] <= a <= region[1])
    faults: dict[str, Fault] = {}
    for p, d in docs:
        f = d["fault"]
        lab = fault_label(f["addr"], f["model"], f.get("seed_regs", []), d["noalias"])
        flt = faults.get(lab)
        if flt is None:
            flt = faults[lab] = Fault(lab, f["addr"], f["text"], f["model"],
                                      tuple(f.get("seed_regs", [])), d["noalias"])
        flt.sources.append(p)
        flt.file_entries[p] = d.get("entries")
        recs = d["instructions"]
        cands = d.get("S1_candidates", d.get("S1", []))
        flt.file_candidates[p] = [recs[k]["addr"] for k in cands if in_region(recs[k]["addr"])]
    for flt in faults.values():
        if len(flt.sources) > 1:
            warnings.append(f"fault {flt.label} is given by {len(flt.sources)} files "
                            f"({', '.join(flt.sources)}): analysed once, with the merged entry points")
    return Stage1Input(rebuild_insns(d0["instructions"]), list(faults.values()), scope, region,
                       noalias_all, tuple(sorted(ents)), [p for p, _ in docs], warnings)


def rerun_stage1(inp: Stage1Input, lifted: list[Lifted], tool_dir: str | None = None) -> list[str]:
    """Run Stage 1 for every fault on the original program with the merged entry points
    and Stage 2's scope and region; fill in the faults' sets. Returns notes on files
    whose candidates differ from the rerun."""
    idx = {L.insn.addr: k for k, L in enumerate(lifted)}
    region = inp.region
    in_region = (lambda a: True) if region is None else (lambda a: region[0] <= a <= region[1])
    cfg = CFG.build(lifted)
    notes: list[str] = []
    for flt in inp.faults:
        if flt.addr not in idx:
            raise Stage2Error(f"fault {flt.label}: {flt.addr:#x} is not an instruction address")
        res = run_slice(lifted, cfg, idx[flt.addr], flt.model, flt.seed_regs, flt.noalias,
                        entry_addrs=inp.entries)
        addr = lambda k: lifted[k].insn.addr  # noqa: E731
        prop = s1(res)
        obs = s_observation(res, tool_dir)
        cands = s1_candidates(res, prop, obs)
        conv = conversion_check(res, flag_table(res), inp.scope, region, candidates=cands)
        flt.reachable = res.fault_reachable
        flt.propagation = {addr(k) for k in prop}
        flt.observation = {addr(k): list(o["flags"]) for k, o in obs.items()}
        flt.candidates = [addr(k) for k in cands if in_region(addr(k))]
        flt.verdicts = {addr(k): c["verdict"] for k, c in conv.items()}
        flt.affected = [addr(k) for k in res.affected()]
        if not flt.reachable:
            notes.append(f"fault {flt.label} is not reachable from an entry point "
                         f"(entries: first instruction, function symbols, {_hexes(inp.entries)})")
        for p, fc in flt.file_candidates.items():
            if set(fc) != set(flt.candidates):
                fe = flt.file_entries[p]
                made = ("an unknown --entry" if fe is None else "no --entry" if not fe
                        else f"--entry {_hexes(fe)}")
                notes.append(f"fault {flt.label}: {p} lists {len(fc)} candidate(s), the rerun with "
                             f"the merged entry points {_hexes(inp.entries)} finds "
                             f"{len(flt.candidates)} (the file was made with {made})")
    return notes
