"""Step 4 - concrete runs of the converted program (Unicorn), and the checks of the
benign flag sets.

Machine runs the patched program from a concrete input of the domain and records the
NZCV value after every execution of a monitor point. It can stop before an execution
of an instruction, save the state, and continue from there with one fault (step 5
uses this for the campaign).

Checks of step 3's sets (they need no trust in the symbolic execution):
    witness replay   every confirmed value in B_m comes with a solver model; that
                     input is run and m must show the value
    benign sweep     runs over valid inputs must never show a value outside B_m:
                     a cover sweep puts every element value at every element position
                     (run r: element i = value number (r + i) of the range, so the
                     |range| runs cover every (position, value) pair), plus random
                     inputs with random placements, registers and NZCV at entry

IT blocks. Unicorn (QEMU) translates an IT block as a whole: the code hook is not
called for an instruction whose IT condition fails, a stop requested inside a block
takes effect only after it, and a pc written inside a block does not skip the
instruction. So:
    - an execution is recorded when the hook is called (as on the symbolic side, an
      instruction skipped by its condition is not an execution); no static condition
      is evaluated, so a fault that changes the flags or skips the IT instruction is
      recorded as the hardware would run it;
    - a run is stopped only outside IT blocks: for a fault site inside a block, at the
      IT instruction (step 5);
    - an instruction skip replaces the instruction by a NOP of the same size for its
      one execution (code patch, translation cache dropped), which is what a skipped
      slot does: the IT state still advances;
    - register, flag and memory corruptions are written from the hook, which works
      inside a block.
probe_unicorn() checks these properties of the installed Unicorn once.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

from unicorn import (Uc, UcError, UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ,
                     UC_HOOK_MEM_WRITE, UC_MODE_MCLASS, UC_MODE_THUMB)
from unicorn import arm_const as A

from ..stage1.validate import REGS, stub_sites
from .step1_load import NEVER, Domain, Stage3Error
from .step3_benign import Benign

STUB = bytes.fromhex("0918" "7047")          # adds r1, r1, r0 ; bx lr (as Stage 2's checker)
NOP16, NOP32 = bytes.fromhex("00bf"), bytes.fromhex("aff30080")
STATE_REGS = [f"r{i}" for i in range(13)] + ["sp", "lr"]
FLAG_BIT = {"N": 3, "Z": 2, "C": 1, "V": 0}


@dataclass(frozen=True)
class Fault:
    """One fault at one execution of the site, in one named fault model.

    skip            the instruction does nothing (NOP of the same size)
    reg-writeback   the value written back to destination register `target` is wrong
    reg-file        register `target` is corrupted right after the instruction
    computation     the result is wrong inside the datapath: the destination and the
                    N and Z flags the instruction sets follow the wrong result (C and V
                    as computed)
    memory-data     the data of memory access number `target` (0 = first) is wrong:
                    a load reads wrong data (memory keeps the right value), a store
                    writes wrong data
    flag            flag `target` (N, Z, C or V) that the instruction writes is flipped
    op: 'flip' (xor value) or 'set' (value); width: bits of the target;
    access: 'read' | 'write' (memory-data); nz: the flags among N, Z the instruction
    sets (computation)
    """
    model: str
    target: str = ""
    op: str = "skip"
    value: int = 0
    width: int = 32
    access: str = ""
    nz: tuple = ()

    def label(self) -> str:
        if self.model == "skip":
            return "skip"
        if self.model == "flag":
            return f"flip {self.target}"
        what = f"access {self.target}" if self.model == "memory-data" else self.target
        if self.op == "flip":
            return f"{what} flip bit {self.value.bit_length() - 1}"
        return f"{what} = {self.value:#x}"

    def apply(self, v: int) -> int:
        mask = (1 << self.width) - 1
        return (v ^ self.value) & mask if self.op == "flip" else self.value & mask


@dataclass
class Run:
    records: list                # [(monitor address, NZCV)]
    status: str                  # 'returned' | 'exited' | 'crashed' | 'hung' | 'stopped'
    final: dict = field(default_factory=dict)        # registers (and pc) at the end
    site_count: int = 0          # executions of stop_site before the stop
    anchors: list = field(default_factory=list)      # per execution of count_site: how
                                                     # often anchor had executed before it
    fault_reached: bool = False  # the faulted execution of the site happened
    fault_injected: bool = False # the fault was applied (the access happened, ...)
    post: tuple | None = None    # state right after the faulted execution
    error: str = ""              # Unicorn's error for a crash


_PROBED: dict = {}


def _asm_probe() -> dict:
    """Behaviour of the installed Unicorn on an IT block (see the module docstring).
    Code: cmp r0, r1; itt eq; addeq r2, #1; addeq.w r3, r3, #1; subs r6, #1; bne;
    executed twice."""
    code = bytes.fromhex("0226884204bf013203f10103013ef8d100bf00bf")
    base = 0x08000000
    out = {}

    def run(r0, mode):
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        uc.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_M4)
        uc.mem_map(base, 0x1000)
        uc.mem_write(base, code)
        uc.reg_write(A.UC_ARM_REG_R0, r0)
        uc.reg_write(A.UC_ARM_REG_R1, 5)
        st = {"n": 0, "pending": False, "seen": []}

        def h(u, a, s, _):
            st["seen"].append(a - base)
            if st["pending"]:
                st["pending"] = False
                if mode == "write":
                    u.reg_write(A.UC_ARM_REG_R2, u.reg_read(A.UC_ARM_REG_R2) ^ 0x100)
                elif mode == "nop":
                    u.mem_write(base + 6, code[6:8])
                    u.ctl_remove_cache(base + 6, base + 8)
            if a - base == 6:
                st["n"] += 1
                st["pending"] = st["n"] == 1
        if mode == "nop":
            uc.mem_write(base + 6, NOP16)
        uc.hook_add(UC_HOOK_CODE, h)
        uc.emu_start(base | 1, base + len(code) - 2)
        return st["seen"], uc.reg_read(A.UC_ARM_REG_R2), uc.reg_read(A.UC_ARM_REG_R3)

    seen, r2, r3 = run(6, "none")
    out["no hook for IT-false instructions"] = 6 not in seen and 8 not in seen and r2 == r3 == 0
    seen, r2, r3 = run(5, "write")
    out["register write from the hook inside an IT block"] = (r2, r3) == (0x102, 2)
    seen, r2, r3 = run(5, "nop")
    out["NOP patch of one IT slot, restored after it"] = (r2, r3) == (1, 2)
    return out


def probe_unicorn() -> None:
    if not _PROBED:
        _PROBED.update(_asm_probe())
    bad = [k for k, ok in _PROBED.items() if not ok]
    if bad:
        raise Stage3Error("the installed Unicorn does not behave as Stage 3 assumes: "
                          + "; ".join(bad))


class Machine:
    """Runs the converted program (Cortex-M4, Thumb)."""

    def __init__(self, insns, domain: Domain, monitors, max_steps: int = 200000):
        probe_unicorn()
        self.insns = insns
        self.addrs = {i.addr: i for i in insns}
        self.dom = domain
        self.monitors = set(monitors)
        self.max_steps = max_steps
        self.stubs = stub_sites(insns)
        lo = min(i.addr for i in insns) & ~0xFFF
        hi = (max(i.end for i in insns) + 0xFFF) & ~0xFFF
        self.code_pages = (lo, max(hi - lo, 0x1000))
        self.code = (min(i.addr for i in insns), max(i.end for i in insns))

    # ------------------------------------------------------------------ setup
    def new(self, inp: dict, image: dict[int, bytes]) -> Uc:
        for base, data in image.items():                 # objects must not cover code
            for lo, hi in [self.code] + [(a, a + len(STUB)) for a in self.stubs]:
                if base < hi and lo < base + len(data):
                    raise Stage3Error(f"an object at {base:#x} overlaps code at {lo:#x}")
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
            pages.add(ret & ~0xFFF)                       # seen by the hook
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
        uc._fp_ret = ret                                  # where a return goes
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

    @staticmethod
    def state(uc: Uc, regions) -> tuple:
        """Architectural state: pc, registers, NZCV, the bytes of the regions."""
        return (uc.reg_read(A.UC_ARM_REG_PC) & ~1,
                tuple(uc.reg_read(REGS[r]) for r in STATE_REGS),
                uc.reg_read(A.UC_ARM_REG_APSR_NZCV) >> 28,
                tuple(bytes(uc.mem_read(b, n)) for b, n in regions))

    # ------------------------------------------------------------------ one run
    def run(self, uc: Uc, start: int, stop_site: int | None = None, stop_k: int = -1,
            fault: Fault | None = None, fault_site: int | None = None,
            post_regions=None, count: tuple[int, int] | None = None,
            budget: int | None = None) -> Run:
        """Run from start until control leaves the listing.

        stop_site/stop_k: stop before the stop_k-th (0-based) execution of stop_site
            (never inside an IT block: step 5 stops at the IT instruction).
        fault/fault_site: inject fault at the first execution of fault_site; with
            post_regions, record the state right after it (Run.post).
        count=(site, anchor): for each execution of site, how many times anchor has
            executed before it (Run.anchors).
        """
        st = {"prev": None, "steps": 0, "site": 0, "pending": None, "stopped": False,
              "armed": fault is not None, "in_site": False, "access": 0, "mem": None,
              "reached": False, "injected": False, "post": None, "anchor": 0}
        recs: list = []
        anchors: list = []
        addrs, mons, stubs = self.addrs, self.monitors, self.stubs
        limit = budget or self.max_steps
        site_insn = self.addrs.get(fault_site) if fault is not None else None
        patched = None
        if fault is not None and fault.model == "skip":   # NOP for the one execution
            patched = (fault_site, site_insn.raw)
            uc.mem_write(fault_site, NOP16 if site_insn.size == 2 else NOP32)
            uc.ctl_remove_cache(fault_site, site_insn.end)

        def unpatch(u):
            nonlocal patched
            if patched is not None:
                a, raw = patched
                u.mem_write(a, raw)
                u.ctl_remove_cache(a, a + len(raw))
                patched = None

        def after_site(u):
            """The faulted execution has completed: apply the fault, record the state."""
            f = st["pending"]
            st["pending"] = None
            st["in_site"] = False
            if f.model == "skip":
                unpatch(u)
            elif f.model in ("reg-writeback", "reg-file", "computation"):
                v = f.apply(u.reg_read(REGS[f.target]))
                u.reg_write(REGS[f.target], v)
                if f.model == "computation" and f.nz:
                    nz = u.reg_read(A.UC_ARM_REG_APSR_NZCV)
                    if "N" in f.nz:
                        nz = (nz & ~(1 << 31)) | ((v >> 31) & 1) << 31
                    if "Z" in f.nz:
                        nz = (nz & ~(1 << 30)) | int(v == 0) << 30
                    u.reg_write(A.UC_ARM_REG_APSR_NZCV, nz)
                st["injected"] = True
            elif f.model == "flag":
                nz = u.reg_read(A.UC_ARM_REG_APSR_NZCV)
                u.reg_write(A.UC_ARM_REG_APSR_NZCV, nz ^ (1 << (28 + FLAG_BIT[f.target])))
                st["injected"] = True
            elif f.model == "memory-data" and st["mem"] is not None:
                kind, addr, size, data = st["mem"]
                if kind == "read":                   # memory keeps the right value
                    u.mem_write(addr, data)
                else:
                    u.mem_write(addr, f.apply(data).to_bytes(size, "little"))
                    st["injected"] = True
            if post_regions is not None:
                st["post"] = self.state(u, post_regions)

        def on_mem(u, acc, addr, size, value, _):
            if not st["in_site"]:
                return
            j = st["access"]
            st["access"] += 1
            f = st["pending"]
            if f is None or str(j) != f.target:
                return
            if size * 8 != f.width:
                st["mem_error"] = (f"memory access {j} at {fault_site:#x} has {size} bytes, "
                                   f"the fault expects {f.width // 8}")
                return
            if f.access == "read":
                orig = bytes(u.mem_read(addr, size))
                v = f.apply(int.from_bytes(orig, "little"))
                u.mem_write(addr, v.to_bytes(size, "little"))
                st["mem"] = ("read", addr, size, orig)
                st["injected"] = True                 # the load reads the wrong data
            else:
                st["mem"] = ("write", addr, size, value & ((1 << 8 * size) - 1))

        def on_code(u, addr, size, _):
            if st["pending"] is not None:            # after the faulted instruction
                after_site(u)
            p = st["prev"]
            if p is not None:
                recs.append((p, u.reg_read(A.UC_ARM_REG_APSR_NZCV) >> 28))
                st["prev"] = None
            if addr not in addrs:
                if not any(s <= addr < s + len(STUB) for s in stubs):
                    u.emu_stop()
                return
            if count is not None:
                if addr == count[1]:
                    st["anchor"] += 1
                if addr == count[0]:
                    anchors.append(st["anchor"] - (count[0] == count[1]))
            if addr == stop_site:
                if st["site"] == stop_k:
                    st["stopped"] = True
                    u.emu_stop()
                    return
                st["site"] += 1
            if st["armed"] and addr == fault_site:
                st["armed"] = False
                st["reached"] = True
                st["injected"] = fault.model == "skip"     # the NOP runs in its place
                st["pending"] = fault
                st["in_site"] = True
                st["access"] = 0
            if addr in mons:
                st["prev"] = addr
            st["steps"] += 1
            if st["steps"] > limit:
                u.emu_stop()

        hooks = [uc.hook_add(UC_HOOK_CODE, on_code)]
        if fault is not None and fault.model == "memory-data":
            hooks.append(uc.hook_add(UC_HOOK_MEM_READ if fault.access == "read"
                                     else UC_HOOK_MEM_WRITE, on_mem))
        status, error = "normal", ""
        try:
            uc.emu_start(start | 1, NEVER, count=limit * 4)
        except UcError as e:
            status, error = "crashed", str(e)
        for h in hooks:
            uc.hook_del(h)
        if st.get("mem_error"):
            raise Stage3Error(st["mem_error"])
        if st["pending"] is not None and not st["stopped"]:
            after_site(uc)                            # the site was the last instruction,
                                                      # or the run crashed right after it
        unpatch(uc)
        if st["prev"] is not None and status == "normal" and not st["stopped"]:
            recs.append((st["prev"], uc.reg_read(A.UC_ARM_REG_APSR_NZCV) >> 28))
        pc = uc.reg_read(A.UC_ARM_REG_PC) & ~1
        if st["stopped"]:
            status = "stopped"
        elif status == "normal":
            if st["steps"] > limit or pc in addrs:
                status = "hung"
            else:
                status = "returned" if pc == getattr(uc, "_fp_ret", NEVER) else "exited"
        final = {r: uc.reg_read(i) for r, i in REGS.items()}
        final["pc"] = pc
        final["nzcv"] = uc.reg_read(A.UC_ARM_REG_APSR_NZCV) >> 28
        return Run(recs, status, final, st["site"], anchors, st["reached"], st["injected"],
                   st["post"], error)


# ---------------------------------------------------------------------- checks
@dataclass
class CheckResult:
    replayed: int = 0
    not_replayed: int = 0                                  # unconfirmed values (no witness)
    replay_failures: list = field(default_factory=list)   # (monitor, value, what happened)
    runs: int = 0
    cover_runs: int = 0
    executions: int = 0
    outside: list = field(default_factory=list)            # (monitor, value, input kind, run)
    seen: dict = field(default_factory=dict)               # monitor -> values seen
    abnormal: int = 0

    @property
    def ok(self) -> bool:
        return not self.replay_failures and not self.outside and not self.abnormal


def replay_witnesses(m: Machine, ben: Benign, entry: int, res: CheckResult,
                     seed: int = 5) -> None:
    rng = random.Random(seed)
    res.not_replayed += sum(len(ben.unconfirmed(a)) for a in ben.sets)
    for (mon, v), inp in sorted(ben.witnesses.items()):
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
        res.abnormal += run.status != "returned"
        for a, v in run.records:
            res.executions += 1
            res.seen.setdefault(a, set()).add(v)
            if v not in ben.sets.get(a, ()):
                if len(res.outside) < 50:
                    res.outside.append((a, v, kind, r))
