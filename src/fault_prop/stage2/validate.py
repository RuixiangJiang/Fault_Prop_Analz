"""Concrete differential check of Stage 2 (needs: pip install unicorn).

Runs the original and the patched program (from a Stage-2 JSON) from the same random
states, without a fault, and checks two claims:

  equivalence  the patched program executes the same instruction sequence (inserted
               nops skipped), writes the same registers after every instruction (all
               but NZCV), stores the same bytes, and ends the same way with the same
               registers and memory. Different flags at a reader would show up as a
               different branch, a different IT-predicated execution, or a different
               register (adc, mrs). With --scope region, the flags must also be equal
               whenever control leaves the region.
  free regs    a third run of the patched program overwrites, right after every
               monitor point, the registers Stage 2 lists as free there with random
               values (what an inserted mrs Rd, APSR would do). The instruction
               sequence, the stored bytes, the memory and the registers that are live
               at the end (r0-r11 and sp after a return to the caller; all of them
               otherwise) must still be the same.

External calls run a stub at the call target: adds r1, r1, r0 ; bx lr. It writes all
four flags from r0 and r1, which matches the AAPCS rule the analysis uses (the caller
cannot rely on the flags after a call).

Verdict
    PASS          no difference observed, and some trial ran a patched instruction or
                  a monitor point (evidence, not a proof)
    MISMATCH      a difference; the first one is printed
    INCONCLUSIVE  no trial ran a patched instruction or a monitor point
    UNSUPPORTED   the program cannot be run as given (a stub would overlap the code)

    python -m fault_prop.stage2.validate S2.json [--trials 200] [--seed 1]
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from dataclasses import dataclass, field

from unicorn import (Uc, UcError, UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE,
                     UC_MODE_MCLASS, UC_MODE_THUMB)
from unicorn import arm_const as A

from ..stage1.step2_lift import lift
from ..stage1.validate import (FLAGBIT, NEVER, RAM, RAM_SZ, REGS, random_ram, snapshot,
                               stub_overlap, stub_sites)
from .step1_load import rebuild_insns
from .step6_monitor import GPRS, RET_LIVE

STUB = bytes.fromhex("0918" "7047")          # adds r1, r1, r0 ; bx lr
NONFLAG = [f"r{i}" for i in range(13)] + ["sp", "lr"]
FLAGS = ["NG", "ZR", "CY", "OV"]


@dataclass
class Trace:
    steps: list                   # [(addr, state after, [(addr, size, value) stored])]
    final: dict
    status: str                   # 'normal' | 'crashed' | 'hung'
    ram: bytes
    clobbers: int = 0


def watch_list(insns) -> dict[int, list]:
    """Registers to record after each instruction: the ones it writes (from its P-code;
    every register after a call, whose callee runs in between) and xPSR."""
    out = {}
    for L in lift(insns):
        names = NONFLAG if L.kind in ("call", "callind") else \
            [r for r in NONFLAG if r in L.reg_writes]
        out[L.insn.addr] = [(r, REGS[r]) for r in names]
    return out


def _partial(uc, regs) -> dict:
    s = {r: uc.reg_read(i) for r, i in regs}
    x = uc.reg_read(A.UC_ARM_REG_XPSR)
    for f, b in FLAGBIT.items():
        s[f] = (x >> b) & 1
    return s


def run(insns, init_regs: dict, init_ram: bytes, max_steps: int = 20000, stub: bytes = STUB,
        clobber: dict[int, list[str]] | None = None, rng: random.Random | None = None,
        watch: dict[int, list] | None = None) -> Trace:
    """One run of the program from the given state. clobber: {monitor address: free
    registers}; right after a monitor executes, its free registers get random values.
    watch: registers recorded after each instruction (default: all)."""
    every = [(r, REGS[r]) for r in NONFLAG]
    lo = min(i.addr for i in insns) & ~0xFFF
    hi = (max(i.end for i in insns) + 0xFFF) & ~0xFFF
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_M4)
    uc.mem_map(lo, max(hi - lo, 0x1000))
    stubs = stub_sites(insns)
    pages = {p for a in stubs for p in range(a & ~0xFFF, ((a + len(stub) - 1) & ~0xFFF) + 1, 0x1000)}
    for page in sorted(pages):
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
    if "lr" not in init_regs:
        uc.reg_write(A.UC_ARM_REG_LR, NEVER | 1)
    addrs = {i.addr for i in insns}
    steps: list = []
    pending = {"addr": None, "w": [], "clob": None}
    count = {"clobbers": 0}

    def finish(state):
        if pending["addr"] is not None:
            steps.append((pending["addr"], state, pending["w"]))
        pending["addr"], pending["w"] = None, []

    def on_code(uc_, addr, size, _):
        if pending["clob"] is not None:              # right after a monitor point
            for r in pending["clob"]:
                uc_.reg_write(REGS[r], rng.getrandbits(32))
            count["clobbers"] += 1
            pending["clob"] = None
        if addr in addrs and pending["addr"] is not None:
            finish(_partial(uc_, every if watch is None else watch.get(pending["addr"], every)))
        if addr not in addrs and not in_stub(addr):
            uc_.emu_stop()
            return
        if addr in addrs:
            pending["addr"] = addr
            if clobber and addr in clobber:
                pending["clob"] = clobber[addr]
        if len(steps) > max_steps:
            uc_.emu_stop()

    def on_write(uc_, access, address, size, value, _):
        pending["w"].append((address, size, value & ((1 << (8 * size)) - 1)))

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    status = "normal"
    try:
        uc.emu_start(insns[0].addr | 1, NEVER, count=max_steps * 4)
    except UcError:
        status = "crashed"
    finish(_partial(uc, every))
    pc = uc.reg_read(A.UC_ARM_REG_PC) & ~1
    if status == "normal" and (len(steps) > max_steps or pc in addrs):
        status = "hung"
    final = snapshot(uc)
    final["pc"] = pc
    return Trace(steps, final, status, bytes(uc.mem_read(RAM, RAM_SZ)), count["clobbers"])


@dataclass
class Programs:
    orig: list
    patched: list
    pads: set
    patched_addrs: set            # converted instructions
    monitors: dict[int, list[str]]
    scope: str
    region: tuple[int, int] | None
    noalias: bool
    watch: dict = field(default_factory=dict)


def load(s2: dict | str) -> Programs:
    if isinstance(s2, str):
        with open(s2) as fh:
            s2 = json.load(fh)
    if s2.get("stage") != 2:
        raise ValueError("not a Stage-2 JSON (python -m fault_prop.stage2 ... --json)")
    region = tuple(s2["region"]) if s2["region"] else None
    if region is not None and region[1] + 2 in set(s2["pads"]):
        region = (region[0], region[1] + 2)
    orig = rebuild_insns(s2["instructions"])
    return Programs(orig, rebuild_insns(s2["patched_instructions"]),
                    set(s2["pads"]), {p["addr"] for p in s2["patches"]},
                    {m["addr"]: m["free_regs_after"] for m in s2["monitors"]},
                    s2["scope"], region, s2["noalias"], watch_list(orig))


def _diff_regs(a: dict, b: dict, names) -> list[str]:
    return [r for r in names if a[r] != b[r]]


def first_difference(p: Programs, g: Trace, t: Trace, clobbered: bool) -> str | None:
    """None if the two runs agree on what the check compares; otherwise the first
    difference. g: original, t: patched (clobbered: free registers overwritten)."""
    ts = [s for s in t.steps if s[0] not in p.pads]
    if g.status != t.status:
        return f"original run {g.status}, patched run {t.status}"
    full = g.status == "normal"
    gs = g.steps if full else g.steps[:-1]
    ts = ts if full else ts[:-1]
    inside = (lambda a: True) if p.region is None else (lambda a: p.region[0] <= a <= p.region[1])
    for n, ((ga, gst, gw), (ta, tst, tw)) in enumerate(zip(gs, ts)):
        if ga != ta:
            prev = f" after {gs[n - 1][0]:#x}" if n else ""
            return f"step {n}{prev}: original runs {ga:#x}, patched {ta:#x}"
        if gw != tw:
            return f"step {n} ({ga:#x}): stores differ: {gw} vs {tw}"
        if not clobbered:
            d = _diff_regs(gst, tst, [r for r in NONFLAG if r in gst])
            if d:
                return (f"step {n} ({ga:#x}): {d[0]} = {gst[d[0]]:#x} in the original, "
                        f"{tst[d[0]]:#x} patched")
            nxt = gs[n + 1][0] if n + 1 < len(gs) else None
            if p.scope == "region" and inside(ga) and (nxt is None or not inside(nxt)):
                d = _diff_regs(gst, tst, FLAGS)
                if d:
                    return f"step {n} ({ga:#x}): {d[0]} differs where control leaves the region"
    if len(gs) != len(ts):
        return f"original ran {len(gs)} instructions, patched {len(ts)}"
    if full:
        if g.ram != t.ram:
            off = next(i for i in range(len(g.ram)) if g.ram[i] != t.ram[i])
            return f"memory differs at the end, first at {RAM + off:#x}"
        if clobbered:
            names = RET_LIVE if g.final["pc"] == NEVER else set(GPRS)
            names = [r for r in NONFLAG if r in names]
        else:
            names = NONFLAG
        d = _diff_regs(g.final, t.final, names)
        if d:
            return f"{d[0]} differs at the end: {g.final[d[0]]:#x} vs {t.final[d[0]]:#x}"
        if p.scope == "region" and not clobbered:
            d = _diff_regs(g.final, t.final, FLAGS)
            if d:
                return f"{d[0]} differs at the end (--scope region: flags may be live)"
    return None


@dataclass
class Result:
    verdict: str
    trials: int = 0
    ran_patched: int = 0          # trials that executed a patched instruction
    ran_monitor: int = 0          # trials with at least one clobber
    clobbers: int = 0
    abnormal: int = 0             # trials where the original run crashed or hung
    first: str = ""               # first difference
    note: str = ""
    covered: set = field(default_factory=set)       # patched instructions executed

    def summary(self, p: Programs) -> str:
        return (f"Trials:                         {self.trials:6d}\n"
                f"Ran a patched instruction:      {self.ran_patched:6d}  "
                f"({len(self.covered)} of {len(p.patched_addrs)} patched instructions covered)\n"
                f"Ran a monitor point (clobber):  {self.ran_monitor:6d}  ({self.clobbers} clobbers)\n"
                f"Original run crashed or hung:   {self.abnormal:6d}")

    def verdict_line(self) -> str:
        return {"PASS": "PASS: no difference observed",
                "MISMATCH": f"MISMATCH: {self.first}",
                "INCONCLUSIVE": "INCONCLUSIVE: no trial ran a patched instruction or monitor point",
                "UNSUPPORTED": f"UNSUPPORTED: {self.note}"}[self.verdict]


def compare_state(p: Programs, init: dict, ram: bytes, rng: random.Random, max_steps: int,
                  res: Result) -> str | None:
    g = run(p.orig, init, ram, max_steps, watch=p.watch)
    t = run(p.patched, init, ram, max_steps, watch=p.watch)
    c = run(p.patched, init, ram, max_steps, clobber=p.monitors, rng=rng,
            watch={i.addr: [] for i in p.patched})
    res.trials += 1
    hit = {a for a, _, _ in t.steps if a in p.patched_addrs}
    res.covered |= hit
    res.ran_patched += bool(hit)
    res.ran_monitor += bool(c.clobbers)
    res.clobbers += c.clobbers
    res.abnormal += g.status != "normal"
    d = first_difference(p, g, t, False)
    if d:
        return "patched run: " + d
    d = first_difference(p, g, c, True)
    if d:
        return "patched run with free registers overwritten: " + d
    return None


def check(s2, trials: int = 200, seed: int = 1, max_steps: int = 20000,
          init: dict | None = None, mem_words: dict | None = None) -> tuple[Result, Programs]:
    """Random trials, or one chosen state (init / mem_words given)."""
    p = load(s2)
    res = Result("PASS")
    problem = stub_overlap(p.orig, STUB) or stub_overlap(p.patched, STUB)
    if problem:
        return Result("UNSUPPORTED", note=problem), p
    rng = random.Random(seed)
    if init is not None or mem_words is not None:
        regs = {f"r{i}": 0 for i in range(13)}
        regs.update(init or {})
        regs.setdefault("sp", RAM + RAM_SZ - 0x100)
        ram = bytearray(RAM_SZ)
        for a, v in (mem_words or {}).items():
            ram[a - RAM: a - RAM + 4] = (v & 0xFFFFFFFF).to_bytes(4, "little")
        states = [(regs, bytes(ram))]
    else:
        rams = [random_ram(rng) for _ in range(min(trials, 8))]
        states = []
        for t in range(trials):
            if p.noalias:
                regs = {f"r{i}": RAM + i * 0x1000 + 4 * rng.randrange(256) for i in range(13)}
            else:
                regs = {f"r{i}": RAM + 4 * rng.randrange(RAM_SZ // 4 - 64) for i in range(13)}
            for i in (2, 3, 5, 6, 7):
                if rng.random() < 0.5:
                    regs[f"r{i}"] = rng.randrange(8)
            regs["sp"] = RAM + RAM_SZ - 0x100
            states.append((regs, rams[t % len(rams)]))
    for regs, ram in states:
        d = compare_state(p, regs, ram, rng, max_steps, res)
        if d:
            res.verdict, res.first = "MISMATCH", f"trial {res.trials}: {d}"
            return res, p
    if not res.ran_patched and not res.ran_monitor:
        res.verdict = "INCONCLUSIVE"
    return res, p


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m fault_prop.stage2.validate",
                                 description="concrete differential check for Stage 2")
    ap.add_argument("stage2_json")
    ap.add_argument("--trials", type=int, default=200)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--max-steps", type=int, default=20000)
    ap.add_argument("--init", default="", metavar="r0=5,r1=3",
                    help="run one chosen state (other registers 0), no random trials")
    ap.add_argument("--mem", default="", metavar="ADDR=WORD,...",
                    help="32-bit words in RAM for the chosen state")
    a = ap.parse_args(argv)
    init = mem = None
    if a.init or a.mem:
        pairs = lambda text: [kv.split("=") for kv in text.split(",") if kv.strip()]  # noqa: E731
        init = {k.strip(): int(v, 0) for k, v in pairs(a.init)}
        mem = {int(k, 0): int(v, 0) for k, v in pairs(a.mem)}
    try:
        r, p = check(a.stage2_json, a.trials, a.seed, a.max_steps, init, mem)
    except (OSError, ValueError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if r.verdict != "UNSUPPORTED":
        print(r.summary(p))
        print()
    print(r.verdict_line())
    return {"PASS": 0, "MISMATCH": 1, "INCONCLUSIVE": 2, "UNSUPPORTED": 3}[r.verdict]


if __name__ == "__main__":
    sys.exit(main())
