"""Optional soundness check for Stage 1 (needs: pip install unicorn).

Runs the snippet concretely twice from the same state: golden, and with the fault
applied at its first execution. Then checks the static result against what
actually differed:

  * every instruction whose outputs (registers/flags it writes, bytes it stores)
    differ in some execution, whose next instruction differs (a branch that
    decides differently), or that runs a different number of times, must be in
    the static affected set
  * every register that differs when the snippet exits must be in the static
    "tainted at exit" set

When both runs leave the snippet normally (a fully comparable trial), executions
are matched per instruction occurrence (k-th execution against k-th execution), so
code after a control divergence is checked too. When a run raises an exception or
hits the step limit (a partial-trace trial), only the common prefix up to the first
divergence is compared; an instruction that raises only in the faulty run counts as
behaving differently.

A trial counts only if the faulty run reached the fault site and the fault changed
the state there (activated). The verdict is
    PASS          no counterexample observed in any activated trial (evidence, not a proof)
    UNSOUND       an instruction or exit register differed but is not in the static result
    INCONCLUSIVE  no activated trial
    UNSUPPORTED   the snippet cannot be run as given (an external-call stub would
                  overlap its code)

External calls (bl to an address outside the snippet) run a stub placed at the call
target: eors r1, r0 ; bx lr by default, so r1 depends on r0.

Two ways to use it:
  random states   python3 tools/validate_concrete.py LISTING --fault ADDR [--model ...] [--trials N]
  fixed scenario  check_scenario(...) from Python, with chosen registers and memory
                  words, e.g. two pointers in memory that are equal (see tests/test_concrete.py)
"""
from __future__ import annotations

import argparse
import os
import random
import re
from array import array
import sys
from dataclasses import dataclass, field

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
REGS = {f"r{i}": getattr(A, f"UC_ARM_REG_R{i}") for i in range(13)}
REGS.update(sp=A.UC_ARM_REG_SP, lr=A.UC_ARM_REG_LR)
FLAGBIT = {"NG": 31, "ZR": 30, "CY": 29, "OV": 28}
CALLW = {"r0", "r1", "r2", "r3", "r12", "NG", "ZR", "CY", "OV"}


@dataclass
class Run:
    trace: list            # [(addr, state_after, [(addr, size, value) stored])]
    final: dict            # register/flag state when the run stopped
    normal: bool           # left the snippet (not a crash, not the step limit)
    reached: bool = False  # faulty run: the fault site was reached
    crashed: bool = False  # an exception (bad memory access, undefined instruction)
    hung: bool = False     # stopped by the step limit
    ram: bytes = b""       # RAM when the run stopped


def _byte_key(name: str):
    reg, _, off = name.partition(" + ")
    return (_reg_key(reg), int(off or 0))


def _reg_key(name: str):
    order = [f"r{i}" for i in range(13)] + ["sp", "lr", "NG", "ZR", "CY", "OV"]
    return (order.index(name), name) if name in order else (len(order), name)


def _bytes(names) -> str:
    return ", ".join(sorted(names, key=_byte_key))


@dataclass
class Result:
    verdict: str           # PASS | UNSOUND | INCONCLUSIVE
    static: set
    observed: set
    missed: set            # observed but not static
    missed_exit: set       # registers differing at exit but not in the static exit taint
    trials: int = 0
    reached: int = 0
    activated: int = 0     # = trials that count
    full: int = 0          # activated, both runs left the snippet normally
    partial: int = 0       # activated, a run raised or hit the step limit: prefix compared
    exceptions: int = 0    # the faulty run raised and the golden run did not
    hangs: int = 0         # the faulty run hit the step limit and the golden run did not
    note: str = ""         # reason for UNSUPPORTED
    mem_diff: set = field(default_factory=set)      # bytes differing at exit ('r4 + 1')
    missed_mem: set = field(default_factory=set)    # ... not in the static exit memory
    exit_values: dict = field(default_factory=dict)  # one-trial runs: reg -> (golden, faulty)

    @property
    def valid(self) -> int:
        return self.activated

    @property
    def ok(self) -> bool:
        return self.verdict == "PASS"

    def summary(self) -> str:
        s = (f"Total trials:              {self.trials:6d}\n"
             f"Fault site reached:        {self.reached:6d}\n"
             f"Fault activated:           {self.activated:6d}\n"
             f"Fully comparable trials:   {self.full:6d}\n"
             f"Partial-trace trials:      {self.partial:6d}\n"
             f"Fault-induced exceptions:  {self.exceptions:6d}")
        if self.hangs:
            s += f"\nFault-induced step-limit:  {self.hangs:6d}"
        if self.mem_diff:
            names = sorted(self.mem_diff, key=_byte_key)
            s += "\nDiffering bytes at exit:\n" + "\n".join(f"    {n}" for n in names[:24])
            if len(names) > 24:
                s += f"\n    ... {len(names) - 24} more"
        return s

    def exit_table(self) -> str:
        if not self.exit_values:
            return ""
        fmt = lambda v: str(v) if v < 0x10000 else f"{v:#010x}"  # noqa: E731
        rows = sorted(self.exit_values, key=_reg_key)
        return "Register  Golden      Faulty\n" + "\n".join(
            f"{r:<9} {fmt(self.exit_values[r][0]):<11} {fmt(self.exit_values[r][1])}" for r in rows)

    def verdict_line(self) -> str:
        if self.verdict == "PASS":
            return "PASS: No counterexample observed"
        if self.verdict == "UNSOUND":
            return ("UNSOUND: observed but not static: " + str(sorted(map(hex, self.missed)))
                    + (f"; differ at exit but not tainted: {sorted(self.missed_exit)}"
                       if self.missed_exit else "")
                    + (f"; memory differing at exit but not tainted: {_bytes(self.missed_mem)}"
                       if self.missed_mem else ""))
        if self.verdict == "UNSUPPORTED":
            return f"UNSUPPORTED: {self.note}"
        return "INCONCLUSIVE"


def snapshot(uc) -> dict:
    s = {n: uc.reg_read(r) for n, r in REGS.items()}
    xpsr = uc.reg_read(A.UC_ARM_REG_XPSR)
    for f, b in FLAGBIT.items():
        s[f] = (xpsr >> b) & 1
    return s


DEFAULT_STUB = bytes.fromhex("4140" "7047")      # eors r1, r0 ; bx lr


_BL = re.compile(r"^bl(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?(\.w)?$")


def stub_sites(insns) -> list[int]:
    """Targets of direct calls that are not instructions of the snippet: a stub runs there."""
    code = {i.addr for i in insns}
    out = set()
    for i in insns:
        if _BL.match(i.mnem.lower()):          # bl / bleq (not bls, ble, blt: branches)
            tok = i.ops.split()[0] if i.ops else ""
            try:
                t = int(tok, 16) & ~1
            except ValueError:
                continue
            if t not in code:
                out.add(t)
    return sorted(out)


def stub_overlap(insns, stub: bytes) -> str | None:
    """Stubs placed at external call targets must not cover any instruction, each
    other, or the RAM that holds the test data."""
    sites = stub_sites(insns)
    for t in sites:
        hit = next((i for i in insns if i.addr < t + len(stub) and t < i.end), None)
        if hit is not None:
            return (f"external stub overlaps input code (stub at {t:#010x}..{t + len(stub) - 1:#010x}, "
                    f"instruction '{hit.text}' at {hit.addr:#010x})")
        if t < RAM + RAM_SZ and RAM < t + len(stub):
            return f"external stub at {t:#010x} overlaps the RAM used for test data"
    for a, b in zip(sites, sites[1:]):
        if b < a + len(stub):
            return (f"external stubs overlap each other (calls to {a:#010x} and {b:#010x}, "
                    f"stub size {len(stub)} bytes)")
    return None


def run(insns, init_regs, init_ram, fault, model, corrupt, flip, max_steps=20000,
        corrupt_mem=False, stub=DEFAULT_STUB) -> Run:
    """corrupt: registers XOR-ed with flip after the faulted instruction (data/regs);
    corrupt_mem: also XOR the bytes the faulted instruction stored (data fault on a store)."""
    lo = min(i.addr for i in insns) & ~0xFFF
    hi = (max(i.end for i in insns) + 0xFFF) & ~0xFFF
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_M4)        # DSP + FPU instructions
    uc.mem_map(lo, max(hi - lo, 0x1000))
    stubs = stub_sites(insns)
    problem = stub_overlap(insns, stub)
    if problem:
        raise ValueError(problem)
    pages = {p for a in stubs for p in range(a & ~0xFFF, ((a + len(stub) - 1) & ~0xFFF) + 1, 0x1000)}
    for page in sorted(pages):                  # every page a stub touches, once
        if not lo <= page < hi:
            uc.mem_map(page, 0x1000)
    for a in stubs:
        uc.mem_write(a, stub)
    for i in insns:
        uc.mem_write(i.addr, i.raw)
    in_stub = lambda a: any(s <= a < s + len(stub) for s in stubs)  # noqa: E731
    uc.mem_map(RAM, RAM_SZ)
    uc.mem_write(RAM, init_ram)
    for n, v in init_regs.items():
        uc.reg_write(REGS[n], v)
    if "lr" not in init_regs:                    # returning from the snippet ends the run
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
        if addr not in addrs and not in_stub(addr):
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
    reached = False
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
                reached = True
                if model == "skip":
                    finish(snapshot(uc))
                    trace.append((f.addr, snapshot(uc), []))
                    nxt = f.end
                else:
                    uc.emu_start(f.addr | 1, NEVER, count=1)
                    pc = uc.reg_read(A.UC_ARM_REG_PC) & ~1
                    if in_stub(pc):
                        # a call leaving the snippet: its outputs are the callee's
                        # results, so the corruption comes after the callee returns
                        uc.emu_start(pc | 1, f.end, count=max_steps)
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
    hung = not crashed and (len(trace) > max_steps or pc in addrs)
    normal = not crashed and not hung
    return Run(trace, snapshot(uc), normal, reached, crashed, hung,
               bytes(uc.mem_read(RAM, RAM_SZ)))


def activated(g: Run, f: Run, fault_addr) -> bool:
    """Did the fault change anything observable: registers, flags or stored bytes
    after the fault site or any later instruction, the instruction sequence, or how
    the run ended? A skipped IT changes nothing right after the fault site (the IT
    state is not visible to Unicorn's code hook); its effect shows in the predicated
    instructions that follow."""
    gi = next((n for n, (a, _, _) in enumerate(g.trace) if a == fault_addr), None)
    fi = next((n for n, (a, _, _) in enumerate(f.trace) if a == fault_addr), None)
    if gi is None or fi is None:
        return fi is not None and gi is None        # golden never ran it: state differs
    if len(g.trace) - gi != len(f.trace) - fi or g.normal != f.normal or g.final != f.final:
        return True
    return any(x != y for x, y in zip(g.trace[gi:], f.trace[fi:]))


def mem_diff(g: Run, f: Run) -> list[int]:
    """RAM bytes that differ when both runs have stopped."""
    out = []
    for c in range(0, min(len(g.ram), len(f.ram)), 256):
        if g.ram[c:c + 256] != f.ram[c:c + 256]:
            out += [RAM + c + i for i in range(256) if g.ram[c + i] != f.ram[c + i]]
    return out


def covered(addr: int, locs, init: dict) -> bool:
    """Is a concrete byte inside one of the static exit-tainted locations? Absolute
    locations (mem[0x20000000:4]) and entry-register locations (mem[r4@in+0x1:3])
    are evaluated; a location whose address cannot be evaluated from the entry
    registers (TOP, loaded pointers, unknown offsets) counts as covering every byte."""
    for loc in locs:
        if loc.base is None or loc.off is None:
            return True
        if not loc.base:                                   # absolute address
            start = loc.off & 0xFFFFFFFF
        elif len(loc.base) == 1:
            root = next(iter(loc.base))
            name = root[:-3] if root.endswith("@in") else None
            if name not in init:
                return True
            start = (init[name] + loc.off) & 0xFFFFFFFF
        else:
            return True
        if ((addr - start) & 0xFFFFFFFF) < loc.size:        # wraps around 2^32 too
            return True
    return False


def symbolic(addr: int, init: dict) -> str:
    """0x20003105 -> 'r4 + 1' (nearest entry register at or below the address);
    stack bytes just below the entry sp -> 'sp - 8'."""
    sp = init.get("sp")
    if sp is not None and sp - 0x400 <= addr < sp:
        return f"sp - {sp - addr}"
    best = min(((addr - v, n) for n, v in init.items() if n != "lr" and 0 <= addr - v < 0x1000),
               default=None)
    if best is None:
        return f"{addr:#010x}"
    return best[1] if best[0] == 0 else f"{best[1]} + {best[0]}"


def compare(g: Run, f: Run, lifted, fault_addr) -> tuple[set[int], set[str]]:
    """Instructions whose behaviour differed, and registers that differ at exit."""
    writes = {L.insn.addr: L.reg_writes | (CALLW if L.kind == "call" else set()) for L in lifted}
    mnem = {L.insn.addr: L.insn.mnem for L in lifted}
    observed: set[int] = set()
    exit_diff: set[str] = set()
    it_body = {L.insn.addr for L in lifted if L.conditional and L.kind not in ("cbranch",)}

    def differs(a, gs, gw, fs, fw, gp=None, fp=None):
        """Outputs of one execution differ: the registers/flags the instruction writes
        (statically, or dynamically in either run: a skipped IT makes moveq.n a movs
        that also sets flags) and the bytes it stores."""
        names = {w for w in writes[a] if w in gs}
        for pre, post in ((gp, gs), (fp, fs)):
            if pre is not None:
                names |= {k for k in post if k != "pc" and pre.get(k) != post[k]}
        return any(gs[w] != fs[w] for w in names) or gw != fw

    # the last entry of a run that crashed or hit the step limit did not complete
    gt = g.trace if g.normal else g.trace[:-1]
    ft = f.trace if f.normal else f.trace[:-1]

    def occurrences(trace):
        occ = {}
        for n, (a, st, w) in enumerate(trace):
            nxt = trace[n + 1][0] if n + 1 < len(trace) else None
            pre = trace[n - 1][1] if n > 0 else None
            occ.setdefault(a, []).append((st, w, nxt, pre))
        return occ

    # k-th execution against k-th execution. An instruction skipped by its IT
    # condition does not appear in Unicorn's trace at all, so it shows up as a
    # different count. An IT makes no decision itself: each predicated instruction
    # decides and is observed through its own count.
    occ_g, occ_f = occurrences(gt), occurrences(ft)
    full = g.normal and f.normal
    for a in occ_g.keys() | occ_f.keys():
        eg, ef = occ_g.get(a, []), occ_f.get(a, [])
        if full and len(eg) != len(ef):
            observed.add(a)                          # ran a different number of times
            continue
        decides = not mnem[a].startswith("it")
        for (gs, gw, gn, gp), (fs, fw, fn, fp) in zip(eg, ef):
            # next = None: left the snippet (full trace) or cut off (partial trace)
            if differs(a, gs, gw, fs, fw, gp, fp) or (
                    decides and gn != fn and (full or None not in (gn, fn))):
                observed.add(a)
                break
    if full:
        exit_diff = {r for r in g.final if r != "pc" and g.final[r] != f.final[r]}
    else:
        # partial trace: counts are cut off, so also take the first divergence of the
        # two instruction sequences (the instruction that decided it) and an
        # instruction that raised only in the faulty run
        start = next((n for n, (a, _, _) in enumerate(f.trace) if a == fault_addr), None)
        if start is not None:
            diverged = False
            for n in range(start + 1, min(len(gt), len(ft))):
                if gt[n][0] != ft[n][0]:
                    prev = gt[n - 1][0]
                    in_it = mnem[prev].startswith("it") or prev in it_body
                    observed.add(min(gt[n][0], ft[n][0]) if in_it else prev)
                    diverged = True
                    break
            last = len(f.trace) - 1
            if (f.crashed and not diverged and last > start and last < len(g.trace)
                    and g.trace[last][0] == f.trace[last][0]
                    and not (g.crashed and last == len(g.trace) - 1)):
                observed.add(f.trace[last][0])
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


def injection_problem(model: str, corrupt: list[str], corrupt_mem: bool) -> str | None:
    """Registers this checker can corrupt: r0-r12, sp, lr and the NZCV flags. With
    --model regs every named register must be among them. With a data fault the
    others (s0-s15, Q, GE after a call) are left alone, as long as something is
    corrupted."""
    missing = [n for n in corrupt if n not in REGS and n not in FLAGBIT]
    if model == "regs" and missing:
        return f"concrete injection for {', '.join(missing)} is not implemented."
    if model == "data" and corrupt and len(missing) == len(corrupt) and not corrupt_mem:
        return f"concrete injection for {', '.join(missing)} is not implemented."
    return None


class _Stats:
    def __init__(self):
        self.trials = self.reached = self.act = self.full = self.partial = 0
        self.exc = self.hangs = 0
        self.observed: set[int] = set()
        self.exit_diff: set[str] = set()
        self.mem_diff: set[str] = set()       # bytes differing at exit, as 'r4 + 1'
        self.missed_mem: set[str] = set()     # ... and not in the static exit memory
        self.exit_values: dict[str, tuple[int, int]] = {}

    def add(self, g: Run, f: Run, lifted, fault_addr, init=None, exit_locs=(),
            keep_values=False) -> None:
        self.trials += 1
        if not f.reached:
            return
        self.reached += 1
        if not activated(g, f, fault_addr):
            return
        self.act += 1
        if g.normal and f.normal:
            self.full += 1
        else:
            self.partial += 1
            self.exc += f.crashed and not g.crashed
            self.hangs += f.hung and not g.hung
        o, e = compare(g, f, lifted, fault_addr)
        self.observed |= o
        self.exit_diff |= e
        if g.normal and f.normal and init is not None:
            for a in mem_diff(g, f):
                name = symbolic(a, init)
                self.mem_diff.add(name)
                if not covered(a, exit_locs, init):
                    self.missed_mem.add(name)
        if keep_values:                       # one chosen state: show its exit registers
            self.exit_values = {r: (g.final[r], f.final[r]) for r in g.final
                                if r != "pc" and g.final[r] != f.final[r]}

    def result(self, res, lifted, unsupported: str | None = None) -> Result:
        static = {lifted[j].insn.addr for j in res.affected()}
        if unsupported:
            return Result("UNSUPPORTED", static, set(), set(), set(), note=unsupported)
        missed = self.observed - static
        missed_exit = self.exit_diff - set(res.exit_regs)
        if missed or missed_exit or self.missed_mem:
            verdict = "UNSOUND"
        elif self.act == 0:
            verdict = "INCONCLUSIVE"
        else:
            verdict = "PASS"
        return Result(verdict, static, self.observed, missed, missed_exit, self.trials,
                      self.reached, self.act, self.full, self.partial, self.exc, self.hangs,
                      mem_diff=self.mem_diff, missed_mem=self.missed_mem,
                      exit_values=self.exit_values)


def check_scenario(src, fault_addr, model="data", regs="", noalias=False, init_regs=None,
                   mem_words=None, flip=0x5A5A, max_steps=20000, stub_hex=None):
    """One concrete run pair from a chosen state. mem_words: {address: 32-bit value};
    stub_hex: Thumb code run at every external call target (default eors r1, r0; bx lr)."""
    insns, lifted, k, res, corrupt, corrupt_mem = _static(src, fault_addr, model, regs, noalias)
    stub = bytes.fromhex(stub_hex) if stub_hex else DEFAULT_STUB
    problem = stub_overlap(insns, stub) or injection_problem(model, corrupt, corrupt_mem)
    if problem:
        return _Stats().result(res, lifted, problem)
    init = {f"r{i}": 0 for i in range(13)}
    init.update(init_regs or {})
    init.setdefault("sp", RAM + RAM_SZ - 0x100)
    ram = bytearray(RAM_SZ)
    for a, v in (mem_words or {}).items():
        ram[a - RAM: a - RAM + 4] = (v & 0xFFFFFFFF).to_bytes(4, "little")
    g = run(insns, init, bytes(ram), None, model, (), 0, max_steps, stub=stub)
    f = run(insns, init, bytes(ram), k, model, corrupt, flip, max_steps, corrupt_mem, stub)
    st = _Stats()
    st.add(g, f, lifted, fault_addr, init, res.exit_locs, keep_values=True)
    return st.result(res, lifted)


def random_ram(rng) -> bytes:
    """Random memory with plenty of valid pointers, so that pointer-chasing code runs
    in the golden run: 40% of the words point into RAM, 15% are small integers,
    10% are zero, the rest random."""
    words = array("I", rng.randbytes(RAM_SZ))
    n = len(words)
    for i in rng.sample(range(n), n * 65 // 100):
        r = rng.random()
        words[i] = (RAM + 4 * rng.randrange(n - 64) if r < 0.615 else
                    rng.randrange(16) if r < 0.846 else 0)
    return words.tobytes()


def check(src, fault_addr, model="data", regs="", noalias=False, trials=300, seed=1,
          max_steps=20000):
    """Many run pairs from random states."""
    insns, lifted, k, res, corrupt, corrupt_mem = _static(src, fault_addr, model, regs, noalias)
    st = _Stats()
    problem = stub_overlap(insns, DEFAULT_STUB) or injection_problem(model, corrupt, corrupt_mem)
    if problem:
        return st.result(res, lifted, problem)
    rng = random.Random(seed)
    rams = [random_ram(rng) for _ in range(min(trials, 8))]     # memory images, reused
    for t in range(trials):
        if noalias:                               # disjoint buffers per base register
            init = {f"r{i}": RAM + i * 0x1000 + 4 * rng.randrange(256) for i in range(13)}
        else:
            init = {f"r{i}": RAM + 4 * rng.randrange(RAM_SZ // 4 - 64) for i in range(13)}
        for i in (2, 3, 5, 6, 7):                 # some small integers (counters, flags)
            if rng.random() < 0.5:
                init[f"r{i}"] = rng.randrange(8)
        init["sp"] = RAM + RAM_SZ - 0x100
        ram = rams[t % len(rams)]
        flip = rng.choice([1 << rng.randrange(32), rng.getrandbits(32) | 1])
        g = run(insns, init, ram, None, model, (), 0, max_steps)
        f = run(insns, init, ram, k, model, corrupt, flip, max_steps, corrupt_mem)
        st.add(g, f, lifted, fault_addr, init, res.exit_locs)
    return st.result(res, lifted)


def main():
    ap = argparse.ArgumentParser(description="concrete soundness check for Stage 1")
    ap.add_argument("listing")
    ap.add_argument("--fault", type=lambda s: int(s, 16), required=True)
    ap.add_argument("--model", default="data", choices=["data", "skip", "regs"])
    ap.add_argument("--regs", default="")
    ap.add_argument("--noalias", action="store_true")
    ap.add_argument("--trials", type=int, default=300)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--max-steps", type=int, default=20000,
                    help="instructions per run before it counts as hung (partial trace)")
    ap.add_argument("--init", default="", metavar="r0=5,r1=3",
                    help="one chosen state instead of random trials (other registers 0)")
    ap.add_argument("--mem", default="", metavar="ADDR=WORD,...",
                    help="32-bit words in RAM for the chosen state (hex or decimal)")
    ap.add_argument("--flip", type=lambda v: int(v, 0), default=0x5A5A,
                    help="XOR mask of the injected corruption in the chosen state")
    ap.add_argument("--stub", default=None, metavar="HEX",
                    help="Thumb code of the external callee (default: eors r1, r0; bx lr)")
    a = ap.parse_args()
    src = open(a.listing).read()
    if a.init or a.mem:
        pairs = lambda text: [kv.split("=") for kv in text.split(",") if kv.strip()]  # noqa: E731
        init = {k.strip(): int(v, 0) for k, v in pairs(a.init)}
        mem = {int(k, 0): int(v, 0) for k, v in pairs(a.mem)}
        r = check_scenario(src, a.fault, a.model, a.regs, a.noalias, init, mem, a.flip,
                           a.max_steps, a.stub)
    else:
        r = check(src, a.fault, a.model, a.regs, a.noalias, a.trials, a.seed, a.max_steps)
    print(f"static affected : {sorted(map(hex, r.static))}")
    if r.verdict != "UNSUPPORTED":
        print(f"observed differ : {sorted(map(hex, r.observed))}")
        print(r.summary())
        if r.exit_values:
            print()
            print(r.exit_table())
        print()
    print(r.verdict_line())
    sys.exit({"PASS": 0, "UNSOUND": 1, "INCONCLUSIVE": 2, "UNSUPPORTED": 3}[r.verdict])


if __name__ == "__main__":
    main()
