"""Optional soundness check for Stage 1 (needs: pip install unicorn).

Runs the snippet concretely twice from the same state: golden, and with the fault
applied at its first execution. Then checks the static result against what
actually differed:

  * every instruction whose outputs (registers/flags it writes, bytes it stores)
    differ in some execution, or that runs a different number of times, must be
    in the static affected set
  * every register that differs when the snippet exits must be in the static
    "tainted at exit" set

When both runs leave the snippet normally, executions are matched per instruction
occurrence (k-th execution against k-th execution), so code after a control
divergence is checked too. When a run crashes or hits the step limit, only the
common prefix up to the first divergence is compared.

Two ways to use it:
  random states   python3 tools/validate_concrete.py LISTING --fault ADDR [--model ...] [--trials N]
  fixed scenario  check_scenario(...) from Python, with chosen registers and memory
                  words, e.g. two pointers in memory that are equal (see tests/test_concrete.py)
"""
from __future__ import annotations

import argparse
import os
import random
import sys
from dataclasses import dataclass

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from unicorn import (Uc, UcError, UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE,  # noqa: E402
                     UC_MODE_MCLASS, UC_MODE_THUMB)
from unicorn import arm_const as A                                                # noqa: E402

from stage1.step1_listing import load_listing                                     # noqa: E402
from stage1.step2_lift import lift                                                # noqa: E402
from stage1.step3_cfg import CFG                                                  # noqa: E402
from stage1.step4_domain import expand_regs                                       # noqa: E402
from stage1.step5_slice import run_slice                                          # noqa: E402

RAM, RAM_SZ = 0x20000000, 0x20000
NEVER = 0x0BAD0000           # "until" address that is never reached (also the fake LR)
STUB = 0x08000800            # external call target: eors r1, r0 ; bx lr  (r1 depends on r0)
REGS = {f"r{i}": getattr(A, f"UC_ARM_REG_R{i}") for i in range(13)}
REGS.update(sp=A.UC_ARM_REG_SP, lr=A.UC_ARM_REG_LR)
FLAGBIT = {"NG": 31, "ZR": 30, "CY": 29, "OV": 28}
CALLW = {"r0", "r1", "r2", "r3", "r12", "NG", "ZR", "CY", "OV"}


@dataclass
class Run:
    trace: list            # [(addr, state_after, [(addr, size, value) stored])]
    final: dict            # register/flag state when the run stopped
    normal: bool           # left the snippet (not a crash, not the step limit)


def snapshot(uc) -> dict:
    s = {n: uc.reg_read(r) for n, r in REGS.items()}
    apsr = uc.reg_read(A.UC_ARM_REG_XPSR)
    for f, b in FLAGBIT.items():
        s[f] = (apsr >> b) & 1
    return s


DEFAULT_STUB = bytes.fromhex("4140" "7047")      # eors r1, r0 ; bx lr


def run(insns, init_regs, init_ram, fault, model, corrupt, flip, max_steps=2000,
        corrupt_mem=False, stub=DEFAULT_STUB) -> Run:
    """corrupt: registers XOR-ed with flip after the faulted instruction (data/regs);
    corrupt_mem: also XOR the bytes the faulted instruction stored (data fault on a store)."""
    lo = min(i.addr for i in insns) & ~0xFFF
    hi = (max(i.end for i in insns) + 0xFFF) & ~0xFFF
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_M4)        # DSP + FPU instructions
    uc.mem_map(lo, max(hi - lo, 0x1000))
    if not lo <= STUB < hi:
        uc.mem_map(STUB & ~0xFFF, 0x1000)
    for i in insns:
        uc.mem_write(i.addr, i.raw)
    uc.mem_write(STUB, stub)
    uc.mem_map(RAM, RAM_SZ)
    uc.mem_write(RAM, init_ram)
    for n, v in init_regs.items():
        uc.reg_write(REGS[n], v)
    uc.reg_write(A.UC_ARM_REG_LR, NEVER | 1)
    addrs = {i.addr: i for i in insns}
    trace = []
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
    crashed = False
    try:
        if fault is None:
            uc.emu_start(start | 1, NEVER, count=max_steps)
        else:
            f = insns[fault]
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
                    for n in corrupt:
                        if n in REGS:
                            uc.reg_write(REGS[n], uc.reg_read(REGS[n]) ^ flip)
                        elif n in FLAGBIT:
                            uc.reg_write(A.UC_ARM_REG_XPSR,
                                         uc.reg_read(A.UC_ARM_REG_XPSR) ^ (1 << FLAGBIT[n]))
                    stored = trace[-1][2] if trace and trace[-1][0] == f.addr else []
                    if corrupt_mem:
                        new = []
                        for a, size, val in stored:
                            bad = (val ^ flip) & ((1 << (8 * size)) - 1)
                            uc.mem_write(a, bad.to_bytes(size, "little"))
                            new.append((a, size, bad))
                        stored = new
                    nxt = uc.reg_read(A.UC_ARM_REG_PC) & ~1
                    if trace and trace[-1][0] == f.addr:      # the faulted step's outputs
                        trace[-1] = (f.addr, snapshot(uc), stored)
                if nxt in addrs:
                    uc.emu_start(nxt | 1, NEVER, count=max_steps)
    except UcError:
        crashed = True
    finish(snapshot(uc))
    pc = uc.reg_read(A.UC_ARM_REG_PC) & ~1
    normal = not crashed and pc not in addrs and len(trace) <= max_steps
    return Run(trace, snapshot(uc), normal)


def compare(g: Run, f: Run, lifted, fault_addr) -> tuple[set[int], set[str]]:
    """Instructions whose behaviour differed, and registers that differ at exit."""
    writes = {L.insn.addr: L.reg_writes | (CALLW if L.kind == "call" else set()) for L in lifted}
    mnem = {L.insn.addr: L.insn.mnem for L in lifted}
    observed: set[int] = set()
    exit_diff: set[str] = set()

    def differs(a, gs, gw, fs, fw):
        names = [w for w in writes[a] if w in gs]
        return any(gs[w] != fs[w] for w in names) or gw != fw

    if g.normal and f.normal:
        occ_g, occ_f = {}, {}
        for a, s, w in g.trace:
            occ_g.setdefault(a, []).append((s, w))
        for a, s, w in f.trace:
            occ_f.setdefault(a, []).append((s, w))
        for a in occ_g.keys() | occ_f.keys():
            eg, ef = occ_g.get(a, []), occ_f.get(a, [])
            if len(eg) != len(ef):
                observed.add(a)                      # ran a different number of times
                continue
            if any(differs(a, gs, gw, fs, fw) for (gs, gw), (fs, fw) in zip(eg, ef)):
                observed.add(a)
        exit_diff = {r for r in g.final if r != "pc" and g.final[r] != f.final[r]}
    else:
        start = next((n for n, (a, _, _) in enumerate(f.trace) if a == fault_addr), None)
        if start is not None:
            for n in range(start + 1, min(len(g.trace), len(f.trace))):
                ga, gs, gw = g.trace[n]
                fa, fs, fw = f.trace[n]
                if ga != fa:
                    prev = g.trace[n - 1][0]
                    observed.add(min(ga, fa) if mnem[prev].startswith("it") else prev)
                    break
                if differs(ga, gs, gw, fs, fw):
                    observed.add(ga)
    observed.discard(fault_addr)
    return observed, exit_diff


def _static(src, fault_addr, model, regs, noalias):
    insns = load_listing(src)
    lifted = lift(insns)
    cfg = CFG.build(lifted)
    k = next(i.idx for i in insns if i.addr == fault_addr)
    seed_regs = expand_regs(regs) if regs else ()
    res = run_slice(lifted, cfg, k, model, seed_regs, noalias)
    corrupt = ([n for n in res.seed_desc if not n.startswith("mem")] if model == "data"
               else list(seed_regs))
    corrupt_mem = model == "data" and any(n.startswith("mem") for n in res.seed_desc)
    return insns, lifted, k, res, corrupt, corrupt_mem


def _verdict(res, lifted, observed, exit_diff):
    static = {lifted[j].insn.addr for j in res.affected()}
    exit_static = set(res.exit_regs)
    ok = observed <= static and exit_diff <= exit_static
    return ok, static, observed, exit_diff - exit_static


def check_scenario(src, fault_addr, model="data", regs="", noalias=False, init_regs=None,
                   mem_words=None, flip=0x5A5A, max_steps=2000, stub_hex=None):
    """One concrete run pair from a chosen state. mem_words: {address: 32-bit value};
    stub_hex: Thumb code for the external callee at 0x08000800 (default eors r1, r0; bx lr)."""
    insns, lifted, k, res, corrupt, corrupt_mem = _static(src, fault_addr, model, regs, noalias)
    stub = bytes.fromhex(stub_hex) if stub_hex else DEFAULT_STUB
    init = {f"r{i}": 0 for i in range(13)}
    init.update(init_regs or {})
    init.setdefault("sp", RAM + RAM_SZ - 0x100)
    ram = bytearray(RAM_SZ)
    for a, v in (mem_words or {}).items():
        ram[a - RAM: a - RAM + 4] = (v & 0xFFFFFFFF).to_bytes(4, "little")
    g = run(insns, init, bytes(ram), None, model, (), 0, max_steps, stub=stub)
    f = run(insns, init, bytes(ram), k, model, corrupt, flip, max_steps, corrupt_mem, stub)
    observed, exit_diff = compare(g, f, lifted, fault_addr)
    return _verdict(res, lifted, observed, exit_diff)


def check(src, fault_addr, model="data", regs="", noalias=False, trials=300, seed=1,
          max_steps=2000):
    """Many run pairs from random states."""
    insns, lifted, k, res, corrupt, corrupt_mem = _static(src, fault_addr, model, regs, noalias)
    rng = random.Random(seed)
    observed: set[int] = set()
    exit_diff: set[str] = set()
    for _ in range(trials):
        if noalias:                               # disjoint buffers per base register
            init = {f"r{i}": RAM + i * 0x1000 + 4 * rng.randrange(256) for i in range(13)}
        else:
            init = {f"r{i}": RAM + 4 * rng.randrange(RAM_SZ // 4 - 64) for i in range(13)}
        for i in (2, 3, 5, 6, 7):                 # some small integers (counters, flags)
            if rng.random() < 0.5:
                init[f"r{i}"] = rng.randrange(8)
        init["sp"] = RAM + RAM_SZ - 0x100
        ram = bytes(rng.randrange(256) if rng.random() < 0.7 else 0 for _ in range(RAM_SZ))
        flip = rng.choice([1 << rng.randrange(32), rng.getrandbits(32) | 1])
        g = run(insns, init, ram, None, model, (), 0, max_steps)
        f = run(insns, init, ram, k, model, corrupt, flip, max_steps, corrupt_mem)
        o, e = compare(g, f, lifted, fault_addr)
        observed |= o
        exit_diff |= e
    return _verdict(res, lifted, observed, exit_diff)


def main():
    ap = argparse.ArgumentParser(description="concrete soundness check for Stage 1")
    ap.add_argument("listing")
    ap.add_argument("--fault", type=lambda s: int(s, 16), required=True)
    ap.add_argument("--model", default="data", choices=["data", "skip", "regs"])
    ap.add_argument("--regs", default="")
    ap.add_argument("--noalias", action="store_true")
    ap.add_argument("--trials", type=int, default=300)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--max-steps", type=int, default=2000)
    a = ap.parse_args()
    ok, static, observed, missed_exit = check(open(a.listing).read(), a.fault, a.model, a.regs,
                                              a.noalias, a.trials, a.seed, a.max_steps)
    print(f"static affected : {sorted(map(hex, static))}")
    print(f"observed differ : {sorted(map(hex, observed))}")
    if ok:
        print("SOUND")
    else:
        print(f"UNSOUND: observed but not static: {sorted(map(hex, observed - static))}"
              + (f"; differ at exit but not tainted: {sorted(missed_exit)}" if missed_exit else ""))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
