"""Stage 1 driver: listing + faulted instruction -> potentially affected instructions.

Examples
  python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O0.dis --fault 0x2a --noalias
  python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O0.dis --fault 0x2a --json s1.json
  arm-none-eabi-objdump -d fw.elf --disassemble=poly_tomsg | python -m fault_prop.stage1 - --fault 0x0800124c
"""
from __future__ import annotations

import argparse
import sys

from .step1_listing import ListingError, load_listing
from .step2_lift import lift
from .step3_cfg import CFG
from .step4_domain import expand_regs
from .step5_slice import run_slice
from .step6_report import print_report, to_json


def find_fault(insns, addr: int | None, index: int | None) -> int:
    if index is not None:
        if not 0 <= index < len(insns):
            raise SystemExit(f"--fault-index {index} out of range 0..{len(insns) - 1}")
        return index
    addr &= ~1                                            # accept Thumb-bit addresses
    for i in insns:
        if i.addr == addr:
            return i.idx
    for i in insns:
        if i.user_addr == addr:
            print(f"[stage1] note: {addr:#x} is the written address of '{i.text}', "
                  f"assembled at {i.addr:#x}", file=sys.stderr)
            return i.idx
    near = min(insns, key=lambda i: abs(i.addr - addr))
    raise SystemExit(f"no instruction at {addr:#x} (nearest: {near.addr:#x} '{near.text}')")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m fault_prop.stage1", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("listing", help="objdump -d output or plain assembly ('-' = stdin)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--fault", type=lambda s: int(s, 16), help="address of the faulted instruction (hex)")
    g.add_argument("--fault-index", type=int, help="0-based position of the faulted instruction")
    ap.add_argument("--model", choices=["data", "skip", "regs"], default="data",
                    help="data: loaded value / result corrupted (default); skip: instruction "
                         "skipped; regs: corrupt the registers given with --regs")
    ap.add_argument("--regs", default="", help="for --model regs, e.g. 'r0' or 'r0,flags' or 'ZR'; "
                    "'pc' corrupts the control flow (the faulty run may continue anywhere)")
    ap.add_argument("--entry", type=lambda s: int(s, 16), action="append", default=[],
                    metavar="ADDR", help="extra entry point (hex); repeatable. Default entries: "
                    "the first instruction and every function symbol in objdump input")
    ap.add_argument("--noalias", action="store_true",
                    help="assume pointers with different provenance never overlap")
    ap.add_argument("--json", metavar="PATH", help="write the full result for Stage 2")
    ap.add_argument("--scope", choices=["function", "region"], default="function",
                    help="conversion check: 'function' = the listing is a whole function, flags "
                         "are dead when it ends; 'region' = the protected region is cut out of a "
                         "larger function, flags may be live wherever control leaves it (a "
                         "return to the caller always kills them)")
    ap.add_argument("--region", metavar="FIRST:LAST",
                    help="protected region inside the listing: addresses of its first and last "
                         "instruction (hex); only its instructions are conversion candidates")
    ap.add_argument("--flags-live-at-exit", action="store_true", help=argparse.SUPPRESS)  # = --scope region
    ap.add_argument("--flags-dead-at-exit", action="store_true", help=argparse.SUPPRESS)  # old default
    ap.add_argument("--cfg", action="store_true", help="print the control-flow graph (blocks and successors)")
    ap.add_argument("--all", action="store_true", help="list every instruction, not only affected ones")
    ap.add_argument("--pcode", action="store_true", help="print P-code of fault site and affected instructions")
    ap.add_argument("--base", type=lambda s: int(s, 16), help="base address for plain assembly without addresses")
    ap.add_argument("--prefix", default="arm-none-eabi-", help="binutils prefix for plain-assembly input")
    ap.add_argument("--toolchain-dir", metavar="DIR",
                    help="directory containing arm-none-eabi-as/ld/objdump (default: PATH, "
                         "$ARM_TOOLCHAIN_BIN, then the usual install locations)")
    a = ap.parse_args(argv)

    text = sys.stdin.read() if a.listing == "-" else open(a.listing).read()
    try:
        insns = load_listing(text, base=a.base, prefix=a.prefix,
                             tool_dir=a.toolchain_dir)                     # step 1
        lifted = lift(insns)                                               # step 2
    except ListingError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    cfg = CFG.build(lifted)                                                # step 3
    fault_idx = find_fault(insns, a.fault, a.fault_index)
    regs = expand_regs(a.regs) if a.model == "regs" else ()
    res = run_slice(lifted, cfg, fault_idx, a.model, regs, a.noalias,
                    entry_addrs=tuple(a.entry))                            # steps 4+5
    scope = "region" if a.flags_live_at_exit else a.scope
    region = None
    if a.region:
        try:
            first, last = (int(x, 16) for x in a.region.split(":"))
        except ValueError:
            print("error: --region takes FIRST:LAST, two hex addresses", file=sys.stderr)
            return 2
        if not any(L.insn.addr == first for L in lifted) or not any(L.insn.addr == last for L in lifted):
            print(f"error: --region {a.region}: both ends must be instruction addresses",
                  file=sys.stderr)
            return 2
        region = (first, last)
    print_report(res, show_all=a.all, show_pcode=a.pcode, scope=scope, region=region,
                 show_cfg=a.cfg, tool_dir=a.toolchain_dir)                 # step 6
    if a.json:
        to_json(res, a.json, scope, region, a.toolchain_dir, entries=tuple(a.entry))
        print(f"\nwrote {a.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
