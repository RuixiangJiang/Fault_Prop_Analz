"""Step 7 - report, JSON for Stage 3, patched listing, patch list.

Outputs
    report         decisions, reasons, joint and patched-program checks, monitor points
    --json         everything below plus the original and the patched instruction list
    --listing-out  the patched program as an objdump -d listing (GNU format): Stage 1
                   and the validator read it like any other listing (data words of the
                   original listing, such as literal pools, are not in it)
    --patch-bin    apply the in-place patches to a raw firmware image (.bin) loaded at
                   --bin-base; the bytes found there must be the original ones
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from ..stage1.step1_listing import Insn
from .step1_load import Stage1Input
from .step4_select import Decision
from .step5_patch import Patched
from .step6_monitor import Monitor

ORDER = ["CONVERT", "REASSEMBLE", "ALREADY", "UNSAFE", "UNSAFE_JOINT", "UNAVAILABLE",
         "UNDECIDED", "ENCODING_MISMATCH"]


@dataclass
class Stage2Result:
    inp: Stage1Input
    decisions: dict[int, Decision]
    joint_log: list[str]
    patched: Patched
    monitors: list[Monitor]
    notes: list[str]
    differ: list[str]
    entry_points: list[int]          # entries of the fault-free CFG (first instruction, ...)
    candidates_only: bool = False


def _hw(raw: bytes) -> str:
    return " ".join(f"{int.from_bytes(raw[i:i + 2], 'little'):04x}" for i in range(0, len(raw), 2))


def listing_text(insns: list[Insn], title: str = "") -> str:
    """objdump -d style listing (GNU, Thumb halfwords) that Stage 1 reads back."""
    out = [f"{title or 'patched program'}:     file format elf32-littlearm", "",
           "", "Disassembly of section .text:", ""]
    func = object()
    for i in insns:
        if i.func is not None and i.func != func:
            out += ["", f"{i.addr:08x} <{i.func}>:"]
        func = i.func
        out.append(f"{i.addr:8x}:\t{_hw(i.raw):<10}\t{i.mnem}" + (f"\t{i.ops}" if i.ops else ""))
    return "\n".join(out) + "\n"


def patch_list(decisions: dict[int, Decision]) -> list[dict]:
    out = []
    for d in sorted(decisions.values(), key=lambda d: d.addr):
        if d.decision != "CONVERT":
            continue
        new = d.new_bytes + (b"\x00\xbf" if d.fit == "pad" else b"")
        out.append({"addr": d.addr, "addr_hex": f"{d.addr:#010x}", "old_bytes": d.old_bytes.hex(),
                    "new_bytes": new.hex(), "old_text": d.text,
                    "new_text": d.s_form + ("; nop" if d.fit == "pad" else "")})
    return out


def apply_to_bin(data: bytes, base: int, insns: list[Insn], patches: list[dict]) -> bytes:
    """Write the patches into a raw image loaded at base. Every instruction of the
    analysed program must be in the image with its original bytes, not only the
    patched ones: the conversions are safe for that program (a cmp replaced by a nop
    elsewhere can make an add's flags reach a branch). Each patch must replace one
    whole instruction of that program with the same number of bytes, so that no
    other instruction is overwritten or moved. Data words of the listing (literal
    pools) are not in the analysed program and are not checked."""
    buf = bytearray(data)
    end = base + len(buf)
    for i in insns:
        if i.addr < base or i.end > end:
            raise ValueError(f"{i.addr:#010x} ({i.text}) is outside the image "
                             f"({len(buf)} bytes at {base:#x}); wrong --bin-base?")
        got = bytes(buf[i.addr - base:i.end - base])
        if got != i.raw:
            raise ValueError(f"{i.addr:#010x}: image has {got.hex()}, the analysed program "
                             f"{i.raw.hex()} ({i.text}); wrong --bin-base, or the image is not "
                             "the analysed program")
    by_addr = {i.addr: i for i in insns}
    done: set[int] = set()
    for p in patches:
        a = p["addr"]
        old, new = bytes.fromhex(p["old_bytes"]), bytes.fromhex(p["new_bytes"])
        i = by_addr.get(a)
        if i is None or old != i.raw:
            raise ValueError(f"patch at {a:#010x}: its old bytes {old.hex()} are not an "
                             "instruction of the analysed program")
        if len(new) != len(old):
            raise ValueError(f"patch at {a:#010x}: {len(new)} new bytes for {len(old)} old "
                             "ones; an in-place patch keeps every address (a longer s-form "
                             "needs reassembly)")
        if a in done:
            raise ValueError(f"two patches at {a:#010x}")
        done.add(a)
        off = a - base
        buf[off:off + len(new)] = new
    return bytes(buf)


def _fmt_fit(d: Decision) -> str:
    n0, n1 = len(d.old_bytes), len(d.new_bytes)
    if not d.new_bytes:
        return ""
    return f"{n0}->{n1}" + (" +nop" if d.fit == "pad" else "")


def _addrs(xs, limit: int = 8) -> str:
    xs = sorted(xs)
    s = ", ".join(f"{a:#x}" for a in xs[:limit])
    return s + (f", ... ({len(xs)} in all)" if len(xs) > limit else "")


def print_report(r: Stage2Result) -> None:
    inp = r.inp
    ds = sorted(r.decisions.values(), key=lambda d: d.addr)
    count = {k: sum(d.decision == k for d in ds) for k in ORDER}
    print("Stage 2 - conversion to flag-setting forms (s-forms)")
    print(f"  input       : {len(inp.sources)} Stage-1 file(s): {', '.join(inp.sources)}")
    for f in inp.faults:
        print(f"  fault       : {f.label}  {f.text}" + ("" if f.reachable else "  (unreachable)"))
    print(f"  scope       : {inp.scope}" + (f", protected region {inp.region[0]:#010x}.."
                                            f"{inp.region[1]:#010x}" if inp.region else ""))
    print("  alias model : " + ("no-alias" if inp.noalias else "conservative")
          + " (fault-free analysis)")
    print("  entry points: " + ", ".join(f"{a:#x}" for a in r.entry_points)
          + (f" (--entry {', '.join(f'{a:#x}' for a in inp.entries)})" if inp.entries else ""))
    what = ("Stage-1 candidates" if r.candidates_only
            else "data-processing instructions" + (" in the region" if inp.region else ""))
    if len(ds) == 1:
        what = what.replace("instructions", "instruction").replace("candidates", "candidate")
    print(f"  decided     : {len(ds)} {what} (" + ", ".join(f"{count[k]} {k}" for k in ORDER
                                                       if count[k]) + ")")
    print()
    if ds:
        w = max(len(d.text) for d in ds)
        ws = max([len(d.s_form or "") for d in ds] + [6])
        print(f"  {'address':<10}  {'instruction':<{w}}  {'decision':<17} {'s-form':<{ws}}  "
              f"{'size':<9} {'S1':<3} observed by (Stage 1)")
        for d in ds:
            obs = "; ".join(f"{lab} {','.join(fl)}" for lab, fl in d.observed.items()) or "-"
            print(f"  {d.addr:#010x}  {d.text:<{w}}  {d.decision:<17} {(d.s_form or '-'):<{ws}}  "
                  f"{_fmt_fit(d):<9} {'yes' if d.s1_candidate else '-':<3} {obs}")
    why = [d for d in ds if d.decision not in ("CONVERT", "ALREADY", "UNAVAILABLE", "UNDECIDED")]
    groups: dict[tuple[str, str], list[int]] = {}
    for d in ds:
        if d.decision in ("UNAVAILABLE", "UNDECIDED"):
            groups.setdefault((d.decision, d.note), []).append(d.addr)
    if why or groups:
        print()
        print("Not converted in place")
        for d in why:
            head = f"  {d.addr:#010x}  {d.text}: {d.decision}"
            if d.decision == "REASSEMBLE":
                print(f"{head} ({d.s_form} is {len(d.new_bytes)} bytes, the original "
                      f"{len(d.old_bytes)}: later addresses move; convert in the assembly source)")
            else:
                print(head)
            for x in d.reasons:
                print(f"      {x}")
        for (dec, note), addrs in groups.items():
            print(f"  {dec} ({note}): {_addrs(addrs)}")
    print()
    sel = [d for d in ds if d.decision in ("CONVERT", "REASSEMBLE")]
    print(f"Joint check ({len(sel)} conversions together, flag reaching definitions): "
          + ("PASS" if not r.joint_log else f"{len(r.joint_log)} conflict(s), dropped as UNSAFE_JOINT"))
    conv = [d for d in ds if d.decision == "CONVERT"]
    pads = sum(d.fit == "pad" for d in conv)
    print(f"Patched program ({len(conv)} in place" + (f", {pads} with a nop" if pads else "")
          + "): " + ("PASS (layout, unchanged instructions, s-forms, control flow, flag "
                     "reaching definitions)" if r.patched.ok else "FAILED"))
    for p in r.patched.problems:
        print(f"  {p}")
    if r.differ:
        print()
        print("Stage-1 conversion verdicts that differ from the fault-free check")
        for t in r.differ:
            print(f"  {t}")
    if r.patched.ok and inp.faults:
        print()
        print("Faults in the original and in the converted program (affected instructions, Stage 1)")
        for f in inp.faults:
            a0, a1 = set(f.affected), set(f.patched_affected)
            line = f"  {f.label}: {len(a0)} in the original, {len(a1)} in the converted program"
            if a0 - a1:
                line += f"; only in the original: {_addrs(a0 - a1)}"
            if a1 - a0:
                line += f"; only in the converted: {_addrs(a1 - a0)}"
            print(line)
    if r.monitors:
        print()
        print("Monitor points (patched program; flags that may differ per fault, Stage 1 rerun)")
        w = max(len(m.text) for m in r.monitors)
        print(f"  {'address':<10}  {'instruction':<{w}}  {'origin':<9} {'writes':<17} "
              f"{'free regs after':<22} {'live flags':<11} observed")
        for m in r.monitors:
            wr = " ".join(x for x in (",".join(m.must), f"({','.join(m.may)})" if m.may else "") if x)
            obs = "; ".join(f"{lab} {','.join(fl)}" for lab, fl in m.observed.items()) or "-"
            free = ",".join(m.free_regs) or "-"
            it = ""
            if m.in_it:
                it = (f"  [IT slot {m.it['it_slot']}/{m.it['it_length']}"
                      + (", insertion needs the IT rewritten" if m.it["requires_it_rewrite"] else "")
                      + "]")
            print(f"  {m.addr:#010x}  {m.text:<{w}}  {m.origin:<9} {wr:<17} {free:<22} "
                  f"{(','.join(m.live_flags) or '-'):<11} {obs}{it}")
    for wmsg in inp.warnings + r.notes:
        print(f"note: {wmsg}")


def to_json(path: str, r: Stage2Result) -> None:
    inp = r.inp
    ds = sorted(r.decisions.values(), key=lambda d: d.addr)

    def ins(i: Insn) -> dict:
        return {"addr": i.addr, "addr_hex": f"{i.addr:#010x}", "bytes": i.raw.hex(),
                "text": i.text, "func": i.func, "user_addr": i.user_addr}

    def it_fields(m: Monitor) -> dict:
        keys = ("it_address", "it_text", "it_condition", "it_slot", "it_length",
                "slot_condition", "requires_it_rewrite")
        out = {"in_it_block": m.in_it}
        out.update({k: m.it.get(k) for k in keys})
        out["requires_it_rewrite"] = bool(m.it.get("requires_it_rewrite"))
        return out

    out = {
        "stage": 2,
        "sources": inp.sources,
        "scope": inp.scope,
        "region": list(inp.region) if inp.region else None,
        "noalias": inp.noalias,
        "entries": list(inp.entries),
        "entry_points": r.entry_points,
        "candidates_only": r.candidates_only,
        "faults": [{"label": f.label, "addr": f.addr, "text": f.text, "model": f.model,
                    "seed_regs": list(f.seed_regs), "noalias": f.noalias,
                    "sources": f.sources, "file_entries": f.file_entries,
                    "original": {"reachable": f.reachable, "affected": f.affected,
                                 "S1_candidates": f.candidates},
                    "patched": {"reachable": f.patched_reachable,
                                "affected": f.patched_affected},
                    "affected_only_original": sorted(set(f.affected) - set(f.patched_affected)),
                    "affected_only_patched": sorted(set(f.patched_affected) - set(f.affected))}
                   for f in inp.faults],
        "summary": {k: sum(d.decision == k for d in ds) for k in ORDER},
        "decisions": [{
            "addr": d.addr, "addr_hex": f"{d.addr:#010x}", "text": d.text,
            "s1_class": d.s1_class, "s1_candidate": d.s1_candidate, "decision": d.decision,
            "s_form": d.s_form, "old_bytes": d.old_bytes.hex(),
            "new_bytes": d.new_bytes.hex() or None, "fit": d.fit, "must_write": d.must,
            "may_write": d.may, "note": d.note, "reasons": d.reasons, "observed": d.observed,
            "propagated": d.propagated, "stage1_verdicts": d.stage1_verdicts} for d in ds],
        "patches": patch_list(r.decisions),
        "reassemble": [{"addr": d.addr, "addr_hex": f"{d.addr:#010x}", "text": d.text,
                        "s_form": d.s_form, "old_size": len(d.old_bytes),
                        "new_size": len(d.new_bytes)}
                       for d in ds if d.decision == "REASSEMBLE"],
        "monitors": [{"addr": m.addr, "addr_hex": f"{m.addr:#010x}", "text": m.text,
                      "original_text": m.original_text, "origin": m.origin,
                      "must_write": m.must, "may_write": m.may, "observed": m.observed,
                      "stage1_observed": m.stage1_observed, "free_regs_after": m.free_regs,
                      "live_flags_after": m.live_flags, "free_flags_after": m.free_flags,
                      **it_fields(m)} for m in r.monitors],
        "verification": {"joint": r.joint_log, "patched": r.patched.problems, "ok": r.patched.ok},
        "stage1_differences": r.differ,
        "warnings": inp.warnings + r.notes,
        "pads": sorted(r.patched.pads),
        "instructions": [ins(i) for i in inp.insns],
        "patched_instructions": [ins(i) for i in r.patched.insns],
    }
    with open(path, "w") as fh:
        json.dump(out, fh, indent=2)
