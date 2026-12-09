"""Optional soundness check for Stage 1 (needs: pip install unicorn).

Runs the snippet concretely from random register/memory states twice: golden,
and with the fault applied at its first execution. Every instruction whose
architectural result differs (registers/flags it writes, memory it stores)
before the two traces diverge in control flow must be in the static set.
After a control divergence, the diverging branch must be in the static set.

    python3 tools/validate_concrete.py LISTING --fault 0x08000480 [--model data] [--trials 300]
"""
from __future__ import annotations

import argparse
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UcError  # noqa: E402
from unicorn import arm_const as A                                                                             # noqa: E402

from stage1.step1_listing import load_listing                                                                  # noqa: E402
from stage1.step2_lift import lift                                                                             # noqa: E402
from stage1.step3_cfg import CFG                                                                               # noqa: E402
from stage1.step4_domain import expand_regs                                                                    # noqa: E402
from stage1.step5_slice import run_slice                                                                       # noqa: E402

RAM, RAM_SZ = 0x20000000, 0x20000
NEVER = 0x0BAD0000          # "until" address that is never reached (also the fake LR)
STUB = 0x08000800            # external call target: eors r1, r0 ; bx lr  (r1 depends on r0)
REGS = {f"r{i}": getattr(A, f"UC_ARM_REG_R{i}") for i in range(13)}
REGS.update(sp=A.UC_ARM_REG_SP, lr=A.UC_ARM_REG_LR)
FLAGBIT = {"NG": 31, "ZR": 30, "CY": 29, "OV": 28}
CALLW = {"r0", "r1", "r2", "r3", "r12", "NG", "ZR", "CY", "OV"}


def snapshot(uc):
    s = {n: uc.reg_read(r) for n, r in REGS.items()}
    apsr = uc.reg_read(A.UC_ARM_REG_XPSR)
    for f, b in FLAGBIT.items():
        s[f] = (apsr >> b) & 1
    return s


def run(insns, init_regs, init_ram, fault, model, seed_regs, rng_corrupt, max_steps=2000):
    lo = min(i.addr for i in insns) & ~0xFFF
    hi = (max(i.end for i in insns) + 0xFFF) & ~0xFFF
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_M4)        # DSP + FPU instructions
    uc.mem_map(lo, max(hi - lo, 0x1000))
    if not lo <= STUB < hi:
        uc.mem_map(STUB & ~0xFFF, 0x1000)
    for i in insns:
        uc.mem_write(i.addr, i.raw)
    uc.mem_write(STUB, bytes.fromhex("4140" "7047"))       # eors r1, r0 ; bx lr
    uc.mem_map(RAM, RAM_SZ)
    uc.mem_write(RAM, init_ram)
    for n, v in init_regs.items():
        uc.reg_write(REGS[n], v)
    uc.reg_write(A.UC_ARM_REG_LR, 0x0BAD0001)
    addrs = {i.addr: i for i in insns}
    trace = []            # (addr, state_after, [mem writes])
    pending = {"addr": None, "w": []}

    def finish(state):
        if pending["addr"] is not None:
            trace.append((pending["addr"], state, pending["w"]))
        pending["addr"], pending["w"] = None, []

    def on_code(uc_, addr, size, _):
        if addr in addrs:
            finish(snapshot(uc_))
        if addr not in addrs and not STUB <= addr < STUB + 4:
            uc_.emu_stop()
            return
        if addr in addrs:
            pending["addr"] = addr
        if len(trace) > max_steps:
            uc_.emu_stop()

    def on_write(uc_, access, address, size, value, _):
        pending["w"].append((address, size, value & ((1 << (8 * size)) - 1)))

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    start = insns[0].addr
    f = insns[fault] if fault is not None else None
    try:
        if fault is None:
            uc.emu_start(start | 1, NEVER, count=max_steps)
        else:
            at_fault = True
            if f.addr != start:
                uc.emu_start(start | 1, f.addr, count=max_steps)
                at_fault = uc.reg_read(A.UC_ARM_REG_PC) & ~1 == f.addr
            if at_fault:
                if model == "skip":
                    finish(snapshot(uc))
                    trace.append((f.addr, snapshot(uc), []))
                    nxt = f.end
                else:
                    uc.emu_start(f.addr | 1, NEVER, count=1)
                    finish(snapshot(uc))
                    for n in seed_regs:
                        if n in REGS:
                            uc.reg_write(REGS[n], uc.reg_read(REGS[n]) ^ rng_corrupt)
                        elif n in FLAGBIT:
                            uc.reg_write(A.UC_ARM_REG_XPSR, uc.reg_read(A.UC_ARM_REG_XPSR) ^ (1 << FLAGBIT[n]))
                    nxt = uc.reg_read(A.UC_ARM_REG_PC) & ~1
                    if trace and trace[-1][0] == f.addr:      # overwrite the faulted step's outputs
                        trace[-1] = (f.addr, snapshot(uc), trace[-1][2])
                if nxt in addrs:
                    uc.emu_start(nxt | 1, NEVER, count=max_steps)
    except UcError:
        pass
    finish(snapshot(uc))
    return trace


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("listing")
    ap.add_argument("--fault", type=lambda s: int(s, 16), required=True)
    ap.add_argument("--model", default="data", choices=["data", "skip", "regs"])
    ap.add_argument("--regs", default="")
    ap.add_argument("--noalias", action="store_true")
    ap.add_argument("--trials", type=int, default=300)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--max-steps", type=int, default=2000)
    a = ap.parse_args()
    ok, static, observed = check(open(a.listing).read(), a.fault, a.model, a.regs, a.noalias,
                                   a.trials, a.seed, a.max_steps)
    print(f"static affected : {sorted(map(hex, static))}")
    print(f"observed differ : {sorted(map(hex, observed))}")
    print("SOUND" if ok else f"UNSOUND: observed but not static: {sorted(map(hex, observed - static))}")
    sys.exit(0 if ok else 1)


def check(src, fault_addr, model="data", regs="", noalias=False, trials=300, seed=1, max_steps=2000):
    insns = load_listing(src)
    lifted = lift(insns)
    cfg = CFG.build(lifted)
    k = next(i.idx for i in insns if i.addr == fault_addr)
    seed_regs = expand_regs(regs) if regs else ()
    res = run_slice(lifted, cfg, k, model, seed_regs, noalias)
    static = {lifted[j].insn.addr for j in res.affected()}
    corrupt = [n for n in res.seed_desc if not n.startswith("mem")] if model == "data" else list(seed_regs)
    writes = {L.insn.addr: L.reg_writes for L in lifted}
    kinds = {L.insn.addr: L.kind for L in lifted}
    mnem = {L.insn.addr: L.insn.mnem for L in lifted}
    rng = random.Random(seed)
    observed: set[int] = set()
    for _ in range(trials):
        init = {f"r{i}": RAM + 4 * rng.randrange(RAM_SZ // 4 - 64) for i in range(13)}
        if noalias:                               # disjoint buffers per base register
            init = {f"r{i}": RAM + i * 0x1000 + 4 * rng.randrange(256) for i in range(13)}
        for i in (3, 5, 6):                       # some small integers too
            if rng.random() < 0.5:
                init[f"r{i}"] = rng.randrange(8)
        init["sp"] = RAM + RAM_SZ - 0x100
        ram = bytes(rng.randrange(256) if rng.random() < 0.7 else 0 for _ in range(RAM_SZ))
        flip = rng.choice([1 << rng.randrange(32), rng.getrandbits(32) | 1])
        g = run(insns, init, ram, None, model, (), 0, max_steps)
        f = run(insns, init, ram, k, model, corrupt, flip, max_steps)
        start = next((n for n, (a_, _, _) in enumerate(f) if a_ == fault_addr), None)
        if start is None:
            continue
        for n in range(start + 1, min(len(g), len(f))):
            ga, gs, gw = g[n]
            fa, fs, fw = f[n]
            if ga != fa:
                prev = g[n - 1][0]
                if mnem[prev].startswith("it"):     # predicated instruction ran in one trace only
                    observed.add(min(ga, fa))
                else:
                    observed.add(prev)              # the instruction that decided differently
                break
            names = [w for w in writes[ga] | (CALLW if kinds[ga] == "call" else set()) if w in gs]
            if any(gs[w] != fs[w] for w in names) or gw != fw:
                observed.add(ga)
            if (n + 1 < len(g) and n + 1 < len(f) and g[n + 1][0] != f[n + 1][0]
                    and not mnem[ga].startswith("it")):
                observed.add(ga)
    observed.discard(fault_addr)
    return observed <= static, static, observed


if __name__ == "__main__":
    main()
