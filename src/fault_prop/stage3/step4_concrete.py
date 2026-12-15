"""Step 4 - concrete runs of the converted program (Unicorn), and the checks of the
benign flag sets.

Machine runs the patched program from a concrete input of the domain and records the
NZCV value after every execution of a monitor point. It can stop before the k-th
execution of a fault site, save the state, and continue from there with a fault
(step 6 uses this for the campaign).

Checks of step 3's sets (they need no trust in the symbolic execution):
    witness replay   every value in B_m comes with a solver model; that input is run
                     and m must show the value (the set has no value without a run)
    benign sweep     runs over valid inputs must never show a value outside B_m:
                     a cover sweep puts every element value at every element position
                     (run r: element i = value number (r + i) of the range, so the
                     |range| runs cover every (position, value) pair), plus random
                     inputs with random placements, registers and NZCV at entry
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

from unicorn import (Uc, UcError, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_MCLASS, UC_MODE_THUMB)
from unicorn import arm_const as A

from ..stage1.validate import REGS, stub_sites
from .step1_load import NEVER, Domain
from .step3_benign import Benign

STUB = bytes.fromhex("0918" "7047")          # adds r1, r1, r0 ; bx lr (as Stage 2's checker)


@dataclass
class Fault:
    """A fault at the k-th execution of the instruction at site."""
    site: int
    kind: str                    # 'skip' | 'xor' | 'set'
    regs: tuple[str, ...] = ()   # destination registers (xor / set)
    value: int = 0               # xor mask or value written

    def label(self) -> str:
        if self.kind == "skip":
            return "skip"
        if self.kind == "xor":
            b = self.value.bit_length() - 1
            return f"flip bit {b}" if self.value == 1 << b else f"xor {self.value:#x}"
        return f"set {self.value:#x}"


@dataclass
class Run:
    records: list                # [(monitor address, NZCV)]
    status: str                  # 'normal' | 'crashed' | 'hung' | 'stopped' (at the site)
    final: dict = field(default_factory=dict)        # registers at the end
    memory: dict = field(default_factory=dict)       # object base -> bytes at the end
    site_count: int = 0


_COND = {
    "eq": lambda n, z, c, v: z, "ne": lambda n, z, c, v: not z,
    "cs": lambda n, z, c, v: c, "hs": lambda n, z, c, v: c,
    "cc": lambda n, z, c, v: not c, "lo": lambda n, z, c, v: not c,
    "mi": lambda n, z, c, v: n, "pl": lambda n, z, c, v: not n,
    "vs": lambda n, z, c, v: v, "vc": lambda n, z, c, v: not v,
    "hi": lambda n, z, c, v: c and not z, "ls": lambda n, z, c, v: not c or z,
    "ge": lambda n, z, c, v: n == v, "lt": lambda n, z, c, v: n != v,
    "gt": lambda n, z, c, v: not z and n == v, "le": lambda n, z, c, v: z or n != v,
    "al": lambda n, z, c, v: True}


def cond_holds(cond: str, nzcv: int) -> bool:
    """Condition code (eq, ne, ..., al) against NZCV (4 bits)."""
    return bool(_COND[cond](*(bool(nzcv >> b & 1) for b in (3, 2, 1, 0))))


class Machine:
    """Runs the converted program. conds: monitor address -> condition of its IT slot.
    Unicorn 2 does not call the code hook for an instruction skipped by its IT
    condition; the condition is also checked here before a monitor execution is
    recorded, so the records never depend on that (as on the symbolic side, a skipped
    instruction is not an execution)."""

    def __init__(self, insns, domain: Domain, monitors, max_steps: int = 200000,
                 conds: dict[int, str] | None = None):
        self.insns = insns
        self.addrs = {i.addr: i for i in insns}
        self.dom = domain
        self.monitors = set(monitors)
        self.conds = {a: c for a, c in (conds or {}).items() if c}
        self.max_steps = max_steps
        self.stubs = stub_sites(insns)
        lo = min(i.addr for i in insns) & ~0xFFF
        hi = (max(i.end for i in insns) + 0xFFF) & ~0xFFF
        self.code_pages = (lo, max(hi - lo, 0x1000))

    # ------------------------------------------------------------------ setup
    def new(self, inp: dict, image: dict[int, bytes]) -> Uc:
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        uc.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_M4)
        lo, size = self.code_pages
        uc.mem_map(lo, size)
        pages = set()
        for a in self.stubs:
            pages |= set(range(a & ~0xFFF, ((a + len(STUB) - 1) & ~0xFFF) + 1, 0x1000))
        for base, data in image.items():
            pages |= set(range(base & ~0xFFF, ((base + len(data) - 1) & ~0xFFF) + 1, 0x1000))
        ret = inp["regs"].get("lr", NEVER | 1) & ~1      # the caller's return address: a
        if ret & ~0xFFF != NEVER:                         # mapped page, so the return is
            pages.add(ret & ~0xFFF)                       # seen by the hook (a normal end)
        for p in sorted(pages):
            if not lo <= p < lo + size:
                uc.mem_map(p, 0x1000)
        for a in self.stubs:
            uc.mem_write(a, STUB)
        for i in self.insns:
            uc.mem_write(i.addr, i.raw)
        for base, data in image.items():
            uc.mem_write(base, data)
        for r, v in inp["regs"].items():
            uc.reg_write(REGS[r], v & 0xFFFFFFFF)
        uc.reg_write(A.UC_ARM_REG_APSR_NZCV, (inp["nzcv"] & 0xF) << 28)
        return uc

    def image(self, inp: dict, rng: random.Random) -> dict[int, bytes]:
        img = self.dom.memory_image(inp, rng)
        for o, raw in inp.get("bytes", {}).items():      # a model's object bytes
            base = inp["bases"][o]
            buf = bytearray(img[base])
            for off, v in raw.items():
                if 0 <= off < len(buf):
                    buf[off] = v
            img[base] = bytes(buf)
        return img

    # ------------------------------------------------------------------ one run
    def run(self, uc: Uc, start: int, stop_site: int | None = None, stop_k: int = -1,
            fault: Fault | None = None, budget: int | None = None) -> Run:
        """Run from start. stop_site/stop_k: stop before the stop_k-th (0-based)
        execution of stop_site. fault: applied at the first execution of fault.site."""
        st = {"prev": None, "steps": 0, "site": 0, "pending": None, "stopped": False,
              "fault": fault}
        recs: list = []
        addrs, mons, stubs, conds = self.addrs, self.monitors, self.stubs, self.conds
        limit = budget or self.max_steps

        def in_stub(a):
            return any(s <= a < s + len(STUB) for s in stubs)

        def on_code(u, addr, size, _):
            if st["pending"] is not None:            # after the faulted instruction
                f = st["pending"]
                for r in f.regs:
                    v = u.reg_read(REGS[r])
                    u.reg_write(REGS[r], (v ^ f.value) if f.kind == "xor" else f.value)
                st["pending"] = None
            p = st["prev"]
            if p is not None:
                recs.append((p, u.reg_read(A.UC_ARM_REG_APSR_NZCV) >> 28))
                st["prev"] = None
            if addr not in addrs:
                if not in_stub(addr):
                    u.emu_stop()
                return
            if addr == stop_site:
                if st["site"] == stop_k:
                    st["stopped"] = True
                    u.emu_stop()
                    return
                st["site"] += 1
            f = st["fault"]
            if f is not None and addr == f.site:
                st["fault"] = None
                if f.kind == "skip":                  # not executed: continue after it
                    u.reg_write(A.UC_ARM_REG_PC, addrs[addr].end | 1)
                    return
                st["pending"] = f
            if addr in mons:
                c = conds.get(addr)
                if c is None or cond_holds(c, u.reg_read(A.UC_ARM_REG_APSR_NZCV) >> 28):
                    st["prev"] = addr
            st["steps"] += 1
            if st["steps"] > limit:
                u.emu_stop()

        h = uc.hook_add(UC_HOOK_CODE, on_code)
        status = "normal"
        try:
            uc.emu_start(start | 1, NEVER, count=limit * 4)
        except UcError:
            status = "crashed"
        uc.hook_del(h)
        if st["prev"] is not None and status == "normal" and not st["stopped"]:
            recs.append((st["prev"], uc.reg_read(A.UC_ARM_REG_APSR_NZCV) >> 28))
        pc = uc.reg_read(A.UC_ARM_REG_PC) & ~1
        if st["stopped"]:
            status = "stopped"
        elif status == "normal" and (st["steps"] > limit or pc in addrs):
            status = "hung"
        final = {r: uc.reg_read(i) for r, i in REGS.items()}
        final["pc"] = pc
        return Run(recs, status, final, {}, st["site"])

    def memory(self, uc: Uc, inp: dict) -> dict[str, bytes]:
        return {o: bytes(uc.mem_read(b, self.dom.objects[o].size))
                for o, b in inp["bases"].items() if o != "stack"}


# ---------------------------------------------------------------------- checks
@dataclass
class CheckResult:
    replayed: int = 0
    not_replayed: int = 0                                  # values of inexact monitors
    replay_failures: list = field(default_factory=list)   # (monitor, value, what happened)
    runs: int = 0
    cover_runs: int = 0
    executions: int = 0
    outside: list = field(default_factory=list)            # (monitor, value, input kind, run)
    seen: dict = field(default_factory=dict)               # monitor -> values seen
    abnormal: int = 0

    @property
    def ok(self) -> bool:
        return not self.replay_failures and not self.outside


def replay_witnesses(m: Machine, ben: Benign, entry: int, res: CheckResult,
                     seed: int = 5) -> None:
    rng = random.Random(seed)
    for (mon, v), inp in sorted(ben.witnesses.items()):
        if mon in ben.inexact:
            res.not_replayed += 1
            continue
        inp = dict(inp)
        inp["regs"] = dict(inp["regs"])
        uc = m.new(inp, m.image(inp, rng))
        r = m.run(uc, entry)
        res.replayed += 1
        got = {x for a, x in r.records if a == mon}
        if v not in got:
            res.replay_failures.append((mon, v, f"run {r.status}, values seen "
                                                f"{sorted(got)}"))


def sweep(m: Machine, ben: Benign, entry: int, res: CheckResult, cover: bool = True,
          random_runs: int = 200, seed: int = 7) -> None:
    rng = random.Random(seed)
    sizes = [len(o.values()) for o in m.dom.objects.values() if o.elem_type]
    plan = ([("cover", r) for r in range(max(sizes))] if cover and sizes else []) + \
        [("random", None) for _ in range(random_runs)]
    for kind, r in plan:
        inp = m.dom.sample(rng, cover=r)
        uc = m.new(inp, m.image(inp, rng))
        run = m.run(uc, entry)
        res.runs += 1
        res.cover_runs += kind == "cover"
        res.abnormal += run.status != "normal"
        for a, v in run.records:
            res.executions += 1
            res.seen.setdefault(a, set()).add(v)
            if v not in ben.sets.get(a, ()):
                if len(res.outside) < 50:
                    res.outside.append((a, v, kind, r))
