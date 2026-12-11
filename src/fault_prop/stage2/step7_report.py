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

from ..stage1.step1_listing import Insn
from .step1_load import Stage1Input
from .step4_select import Decision
from .step5_patch import Patched
from .step6_monitor import Monitor

ORDER = ["CONVERT", "REASSEMBLE", "ALREADY", "UNSAFE", "UNSAFE_JOINT", "UNAVAILABLE",
         "UNDECIDED", "ENCODING_MISMATCH", "NOT_OBSERVING"]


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


def apply_to_bin(data: bytes, base: int, patches: list[dict]) -> bytes:
    """Write the patches into a raw image loaded at base, after checking that the
    original bytes are there."""
    buf = bytearray(data)
    for p in patches:
        off = p["addr"] - base
        old, new = bytes.fromhex(p["old_bytes"]), bytes.fromhex(p["new_bytes"])
        if off < 0 or off + len(old) > len(buf):
            raise ValueError(f"{p['addr_hex']} is outside the image ({len(buf)} bytes at {base:#x})")
        if bytes(buf[off:off + len(old)]) != old:
            raise ValueError(f"{p['addr_hex']}: image has {buf[off:off + len(old)].hex()}, "
                             f"expected {old.hex()} ({p['old_text']}); wrong --bin-base or image?")
        buf[off:off + len(new)] = new
    return bytes(buf)


def _fmt_fit(d: Decision) -> str:
    n0, n1 = len(d.old_bytes), len(d.new_bytes)
    if not d.new_bytes:
        return ""
    return f"{n0}->{n1}" + (" +nop" if d.fit == "pad" else "")


def print_report(inp: Stage1Input, decisions: dict[int, Decision], joint_log: list[str],
                 patched: Patched, mons: list[Monitor], notes: list[str],
                 differ: list[str]) -> None:
    ds = sorted(decisions.values(), key=lambda d: d.addr)
    count = {k: sum(d.decision == k for d in ds) for k in ORDER}
    print("Stage 2 - conversion to flag-setting forms (s-forms)")
    print(f"  input       : {len(inp.sources)} Stage-1 file(s): {', '.join(inp.sources)}")
    for f in inp.faults:
        print(f"  fault       : {f.label}  {f.text}" + ("" if f.reachable else "  (unreachable)"))
    print(f"  scope       : {inp.scope}" + (f", protected region {inp.region[0]:#010x}.."
                                            f"{inp.region[1]:#010x}" if inp.region else ""))
    print("  alias model : " + ("no-alias" if inp.noalias else "conservative")
          + " (fault-free analysis)")
    if inp.entries:
        print("  entries     : " + ", ".join(f"{a:#x}" for a in inp.entries))
    print(f"  candidates  : {len(ds)} (" + ", ".join(f"{count[k]} {k}" for k in ORDER if count[k])
          + ")")
    print()
    if ds:
        w = max(len(d.text) for d in ds)
        ws = max([len(d.s_form or "") for d in ds] + [6])
        print(f"  {'address':<10}  {'instruction':<{w}}  {'decision':<17} {'s-form':<{ws}}  "
              f"{'size':<9} observed by")
        for d in ds:
            obs = "; ".join(f"{lab} {','.join(fl)}" for lab, fl in d.observed.items()) or "-"
            print(f"  {d.addr:#010x}  {d.text:<{w}}  {d.decision:<17} {(d.s_form or '-'):<{ws}}  "
                  f"{_fmt_fit(d):<9} {obs}")
    why = [d for d in ds if d.decision not in ("CONVERT", "ALREADY")]
    if why:
        print()
        print("Not converted in place")
        for d in why:
            head = f"  {d.addr:#010x}  {d.text}: {d.decision}"
            if d.decision == "REASSEMBLE":
                print(f"{head} ({d.s_form} is {len(d.new_bytes)} bytes, the original "
                      f"{len(d.old_bytes)}: later addresses move; convert in the assembly source)")
            elif d.decision in ("UNAVAILABLE", "UNDECIDED"):
                print(f"{head} ({d.note})")
            elif d.decision == "NOT_OBSERVING":
                print(f"{head} (safe, but no fault makes its flags differ)")
            else:
                print(head)
            for r in d.reasons:
                print(f"      {r}")
    print()
    sel = [d for d in ds if d.decision in ("CONVERT", "REASSEMBLE")]
    print(f"Joint check ({len(sel)} conversions together, flag reaching definitions): "
          + ("PASS" if not joint_log else f"{len(joint_log)} conflict(s), dropped as UNSAFE_JOINT"))
    conv = [d for d in ds if d.decision == "CONVERT"]
    pads = sum(d.fit == "pad" for d in conv)
    print(f"Patched program ({len(conv)} in place" + (f", {pads} with a nop" if pads else "")
          + "): " + ("PASS (layout, unchanged instructions, s-forms, control flow, flag "
                     "reaching definitions)" if patched.ok else "FAILED"))
    for p in patched.problems:
        print(f"  {p}")
    if differ:
        print()
        print("Stage-1 conversion verdicts that differ from the fault-free check")
        for t in differ:
            print(f"  {t}")
    if mons:
        print()
        print("Monitor points (patched program; flags that may differ per fault, Stage 1 rerun)")
        w = max(len(m.text) for m in mons)
        print(f"  {'address':<10}  {'instruction':<{w}}  {'origin':<9} {'writes':<12} "
              f"{'free after':<22} observed")
        for m in mons:
            wr = " ".join(x for x in (",".join(m.must), f"({','.join(m.may)})" if m.may else "") if x)
            obs = "; ".join(f"{lab} {','.join(fl)}" for lab, fl in m.observed.items()) or "-"
            free = ",".join(m.free_regs) or "-"
            print(f"  {m.addr:#010x}  {m.text:<{w}}  {m.origin:<9} {wr:<12} {free:<22} {obs}"
                  + ("  [in IT block]" if m.in_it else ""))
    for wmsg in inp.warnings + notes:
        print(f"note: {wmsg}")


def to_json(path: str, inp: Stage1Input, decisions: dict[int, Decision], joint_log: list[str],
            patched: Patched, mons: list[Monitor], notes: list[str], differ: list[str]) -> None:
    ds = sorted(decisions.values(), key=lambda d: d.addr)

    def ins(i: Insn) -> dict:
        return {"addr": i.addr, "addr_hex": f"{i.addr:#010x}", "bytes": i.raw.hex(),
                "text": i.text, "func": i.func, "user_addr": i.user_addr}

    out = {
        "stage": 2,
        "sources": inp.sources,
        "scope": inp.scope,
        "region": list(inp.region) if inp.region else None,
        "noalias": inp.noalias,
        "entries": list(inp.entries),
        "faults": [{"label": f.label, "addr": f.addr, "text": f.text, "model": f.model,
                    "seed_regs": list(f.seed_regs), "noalias": f.noalias,
                    "reachable": f.reachable, "source": f.source} for f in inp.faults],
        "summary": {k: sum(d.decision == k for d in ds) for k in ORDER},
        "candidates": [{
            "addr": d.addr, "addr_hex": f"{d.addr:#010x}", "text": d.text,
            "s1_class": d.s1_class, "decision": d.decision, "s_form": d.s_form,
            "old_bytes": d.old_bytes.hex(), "new_bytes": d.new_bytes.hex() or None,
            "fit": d.fit, "must_write": d.must, "may_write": d.may, "note": d.note,
            "reasons": d.reasons, "observed": d.observed, "propagated": d.propagated,
            "stage1_verdicts": d.stage1_verdicts} for d in ds],
        "patches": patch_list(decisions),
        "reassemble": [{"addr": d.addr, "addr_hex": f"{d.addr:#010x}", "text": d.text,
                        "s_form": d.s_form, "old_size": len(d.old_bytes),
                        "new_size": len(d.new_bytes)}
                       for d in ds if d.decision == "REASSEMBLE"],
        "monitors": [{"addr": m.addr, "addr_hex": f"{m.addr:#010x}", "text": m.text,
                      "original_text": m.original_text, "origin": m.origin,
                      "must_write": m.must, "may_write": m.may, "observed": m.observed,
                      "stage1_observed": m.stage1_observed, "free_regs_after": m.free_regs,
                      "in_it_block": m.in_it} for m in mons],
        "verification": {"joint": joint_log, "patched": patched.problems, "ok": patched.ok},
        "stage1_differences": differ,
        "warnings": inp.warnings + notes,
        "pads": sorted(patched.pads),
        "instructions": [ins(i) for i in inp.insns],
        "patched_instructions": [ins(i) for i in patched.insns],
    }
    with open(path, "w") as fh:
        json.dump(out, fh, indent=2)
