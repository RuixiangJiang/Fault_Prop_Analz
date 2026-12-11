"""Stage 2 driver: Stage-1 results -> safe s-form conversions and the patched program.

Examples
  python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O0.dis --fault 0x2a --noalias --json s1.json
  python -m fault_prop.stage2 s1.json --json s2.json --listing-out patched.dis
  python -m fault_prop.stage2 s1_a.json s1_b.json s1_c.json --json s2.json   (several faults)
  python -m fault_prop.stage2.validate s2.json                               (Unicorn check)
"""
from __future__ import annotations

import argparse
import sys

from ..stage1.step1_listing import ListingError
from ..stage1.step2_lift import lift
from ..stage1.step6_report import classify_mnemonic
from .step1_load import Stage2Error, load_stage1, rerun_stage1
from .step2_golden import golden_analysis, golden_conversion
from .step3_encode import encode_s_forms, have_gnu_as
from .step4_select import decide
from .step5_patch import patch_and_verify
from .step6_monitor import Monitor, monitors
from .step7_report import (Stage2Result, apply_to_bin, listing_text, patch_list, print_report,
                           to_json)


def analyse(paths: list[str], scope: str | None = None, region: tuple[int, int] | None = None,
            region_given: bool = False, entries: tuple[int, ...] = (),
            candidates_only: bool = False, tool_dir: str | None = None) -> Stage2Result:
    inp = load_stage1(paths, scope, region, entries, region_given)              # step 1
    lifted = lift(inp.insns)
    if inp.region is not None:
        addrs = {L.insn.addr for L in lifted}
        if inp.region[0] not in addrs or inp.region[1] not in addrs:
            raise Stage2Error("--region: both ends must be instruction addresses")
    if not have_gnu_as(tool_dir):
        raise Stage2Error("Stage 2 assembles the s-forms with GNU binutils (arm-none-eabi-as, "
                          "-ld, -objdump); not found. Pass their directory with --toolchain-dir "
                          "or set ARM_TOOLCHAIN_BIN")
    notes = rerun_stage1(inp, lifted, tool_dir)
    res = golden_analysis(lifted, inp.noalias, inp.entries)                     # step 2
    entry_points = sorted(lifted[res.cfg.blocks[b][0]].insn.addr for b in res.cfg.entry_blocks)
    if candidates_only:
        cset = set(inp.candidates)
        ks = [k for k, L in enumerate(lifted) if L.insn.addr in cset]
    else:
        r = inp.region
        ks = [k for k, L in enumerate(lifted) if classify_mnemonic(L.insn.mnem)["arith"]
              and (r is None or r[0] <= L.insn.addr <= r[1])]
    conv, flags = golden_conversion(res, ks, inp.scope, inp.region)
    differ = []
    for k in ks:
        if k not in conv:
            continue
        for f in inp.faults:
            v = f.verdicts.get(lifted[k].insn.addr)
            if v is not None and v != conv[k]["verdict"]:
                why = "other alias model" if f.noalias != inp.noalias else "fault-induced control flow"
                differ.append(f"{lifted[k].insn.addr:#010x}  {lifted[k].insn.text}: {v} in "
                              f"Stage 1 for fault {f.label}, {conv[k]['verdict']} here ({why})")
    enc = encode_s_forms(lifted, [k for k in ks if conv.get(k, {}).get("verdict") == "SAFE"],
                         tool_dir)                                              # step 3
    decisions, joint_log = decide(inp, res, ks, conv, flags, enc)               # step 4
    patched = patch_and_verify(res, decisions, enc, inp.scope, inp.region,     # step 5
                               inp.noalias, inp.entries)
    mons: list[Monitor] = []
    if patched.ok:
        mons, more = monitors(inp, decisions, patched, tool_dir)               # step 6
        notes += more
    else:
        notes.append("monitor points skipped: the patched program failed verification")
    return Stage2Result(inp, decisions, joint_log, patched, mons, notes, differ, entry_points,
                        candidates_only)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m fault_prop.stage2", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("stage1_json", nargs="+",
                    help="Stage-1 JSON file(s) of the same listing, one per fault")
    ap.add_argument("--scope", choices=["function", "region"],
                    help="override the files' --scope (needed if they differ)")
    ap.add_argument("--region", metavar="FIRST:LAST",
                    help="override the files' --region (hex addresses of the first and last "
                         "instruction of the protected region)")
    ap.add_argument("--entry", type=lambda s: int(s, 16), action="append", default=[],
                    metavar="ADDR", help="extra entry point (hex), as given to Stage 1; "
                    "needed only for files from a Stage 1 that did not record it")
    ap.add_argument("--candidates-only", action="store_true",
                    help="decide only the Stage-1 candidates of the given faults (default: every "
                         "data-processing instruction of the region, so the converted program "
                         "does not depend on the faults)")
    ap.add_argument("--json", metavar="PATH", help="write the full result for Stage 3")
    ap.add_argument("--listing-out", metavar="PATH",
                    help="write the patched program as an objdump -d listing")
    ap.add_argument("--patch-bin", metavar="IN.bin", help="raw firmware image to patch")
    ap.add_argument("--bin-base", type=lambda s: int(s, 16), default=0x08000000,
                    help="load address of --patch-bin (hex, default 0x08000000)")
    ap.add_argument("--bin-out", metavar="OUT.bin", help="where to write the patched image")
    ap.add_argument("--toolchain-dir", metavar="DIR",
                    help="directory containing arm-none-eabi-as/ld/objdump")
    a = ap.parse_args(argv)

    region = None
    if a.region:
        try:
            region = tuple(int(x, 16) for x in a.region.split(":"))
            assert len(region) == 2
        except (ValueError, AssertionError):
            print("error: --region takes FIRST:LAST, two hex addresses", file=sys.stderr)
            return 2
    if a.patch_bin and not a.bin_out:
        print("error: --patch-bin needs --bin-out", file=sys.stderr)
        return 2
    try:
        r = analyse(a.stage1_json, a.scope, region, bool(a.region), tuple(a.entry),
                    a.candidates_only, a.toolchain_dir)
    except (Stage2Error, ListingError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print_report(r)
    if a.json:
        to_json(a.json, r)
        print(f"\nwrote {a.json}" + ("" if r.patched.ok else
                                     " (it records the failed verification: the checker refuses it)"))
    if a.listing_out and r.patched.ok:
        with open(a.listing_out, "w") as fh:
            fh.write(listing_text(r.patched.insns, a.listing_out))
        print(f"wrote {a.listing_out}")
    if a.patch_bin and r.patched.ok:
        try:
            data = open(a.patch_bin, "rb").read()
            out = apply_to_bin(data, a.bin_base, r.inp.insns, patch_list(r.decisions))
        except (OSError, ValueError) as e:
            print(f"error: --patch-bin: {e}", file=sys.stderr)
            return 2
        with open(a.bin_out, "wb") as fh:
            fh.write(out)
        print(f"wrote {a.bin_out} ({len(patch_list(r.decisions))} patches)")
    return 0 if r.patched.ok else 1


if __name__ == "__main__":
    sys.exit(main())
