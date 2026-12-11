"""Concrete differential check of Stage 2 (needs: pip install unicorn).

Runs the original and the patched program (from a Stage-2 JSON) from the same states,
without a fault, and checks two claims:

  equivalence  the patched program executes the same instruction sequence (inserted
               nops skipped), writes the same registers after every instruction (all
               but NZCV), stores the same bytes, and ends the same way: same status,
               same exit address, same registers and memory. Different flags at a
               reader would show up as a different branch, a different IT-predicated
               execution, or a different register (adc, mrs). With --scope region,
               the flags must also be equal wherever control leaves the region, except
               by a return to the caller (a jump to lr's value at entry: the flags are
               dead there, AAPCS).
  free regs    a third run of the patched program overwrites, right after every
  and flags    monitor point, the registers and the flags Stage 2 lists as free there
               with random values (what inserted mrs / tst instructions would do). The
               instruction sequence, the stored bytes, the exit address, the memory,
               the registers live at the end (r0-r11 and sp after a return to the
               caller, all of them otherwise) and, with --scope region, the flags at
               region exits must still be the same.

States
    Every trial starts at one of the program's entry points (first instruction,
    function symbols, --entry: the ones the static analysis used) and with one of
    the 16 NZCV values; trial t uses entry t mod E and NZCV (t div E) mod 16, so
    16 x E trials cover every pair. Registers and memory are random (pointers into
    RAM, small integers), as in Stage 1's checker. --init/--mem give one chosen
    state instead, run from every entry point with every NZCV value (or the ones
    given with --entry / --nzcv).

External calls run a stub at the call target: adds r1, r1, r0 ; bx lr. It writes all
four flags from r0 and r1, which matches the AAPCS rule the analysis uses (the caller
cannot rely on the flags after a call).

Trials
    completed  the original run left the program normally (return, branch out, end
               of the listing): everything above is compared
    partial    the original run raised an exception (bad memory access) or hit the
               step limit: only the instructions up to there are compared, and the
               patched runs must stop the same way
Coverage (patched instructions and monitor points that ran) is reported separately
for completed and partial trials. Code after the point where a partial run stopped is
not checked by that trial.

A Stage-2 result whose static verification failed (verification.ok false) is not
checked: fix Stage 2 first.

Verdict
    PASS          no difference, and the completed trials ran some patched instruction
                  or monitor point (evidence, not a proof)
    MISMATCH      a difference; the first one is printed
    INCONCLUSIVE  no completed trial ran a patched instruction or a monitor point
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
NZCV_BIT = {"NG": 3, "ZR": 2, "CY": 1, "OV": 0}   # bit in the 4-bit NZCV value


def nzcv_text(v: int) -> str:
    """4-bit NZCV value -> the letters of the flags that are set ('C', 'NZ', 'none')."""
    return "".join(c for n, c in enumerate("NZCV") if v >> (3 - n) & 1) or "none"


def parse_nzcv(text: str) -> int:
    """'2', '0x2', '0b0010' -> 2; the letters of the set flags: 'C' -> 2, 'NZ' -> 12,
    'none' -> 0."""
    t = text.strip()
    if t and t[0].isdigit():
        v = int(t, 0)
        if not 0 <= v <= 15:
            raise ValueError(f"--nzcv {text}: a 4-bit value (N=8, Z=4, C=2, V=1)")
        return v
    if t.lower() == "none":
        return 0
    if not t or any(c.upper() not in "NZCV" for c in t):
        raise ValueError(f"--nzcv {text}: a number 0-15, letters out of NZCV, or none")
    return sum(8 >> "NZCV".index(c.upper()) for c in set(t))


@dataclass
class Trace:
    steps: list                   # [(addr, state after, [(addr, size, value) stored])]
    final: dict
    status: str                   # 'normal' | 'crashed' | 'hung'
    ram: bytes
    clobbered: set = field(default_factory=set)     # monitor points whose free state was overwritten
    overwrites: int = 0                              # number of overwrites
    ret: int = NEVER                                 # return address of the caller (lr at entry)


def watch_list(insns) -> dict[int, list]:
    """Registers to record after each instruction: the ones it writes (from its P-code;
    every register after a call, whose callee runs in between). Flags are always
    recorded."""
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


def run(insns, start: int, init_regs: dict, init_ram: bytes, nzcv: int = 0,
        max_steps: int = 20000, stub: bytes = STUB,
        clobber: dict[int, tuple[list[str], list[str]]] | None = None,
        rng: random.Random | None = None, watch: dict[int, list] | None = None) -> Trace:
    """One run from instruction address start with NZCV = nzcv. clobber: {monitor
    address: (free registers, free flags)}; right after a monitor executes, they get
    random values. watch: registers recorded after each instruction (default: all)."""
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
    ret = init_regs.get("lr", NEVER | 1) & ~1      # a jump here is a return to the caller
    uc.reg_write(A.UC_ARM_REG_APSR_NZCV, (nzcv & 0xF) << 28)
    addrs = {i.addr for i in insns}
    steps: list = []
    pending = {"addr": None, "w": [], "clob": None}
    clobbered: set = set()
    count = [0]

    def finish(state):
        if pending["addr"] is not None:
            steps.append((pending["addr"], state, pending["w"]))
        pending["addr"], pending["w"] = None, []

    def on_code(uc_, addr, size, _):
        if pending["clob"] is not None:              # right after a monitor point
            m, (regs, flags) = pending["clob"]
            for r in regs:
                uc_.reg_write(REGS[r], rng.getrandbits(32))
            if flags:
                x = uc_.reg_read(A.UC_ARM_REG_XPSR) >> 28
                for f in flags:
                    x = (x & ~(1 << NZCV_BIT[f])) | (rng.getrandbits(1) << NZCV_BIT[f])
                uc_.reg_write(A.UC_ARM_REG_APSR_NZCV, x << 28)
            clobbered.add(m)
            count[0] += 1
            pending["clob"] = None
        if addr in addrs and pending["addr"] is not None:
            finish(_partial(uc_, every if watch is None else watch.get(pending["addr"], every)))
        if addr not in addrs and not in_stub(addr):
            uc_.emu_stop()
            return
        if addr in addrs:
            pending["addr"] = addr
            if clobber and addr in clobber:
                pending["clob"] = (addr, clobber[addr])
        if len(steps) > max_steps:
            uc_.emu_stop()

    def on_write(uc_, access, address, size, value, _):
        pending["w"].append((address, size, value & ((1 << (8 * size)) - 1)))

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    status = "normal"
    try:
        uc.emu_start(start | 1, NEVER, count=max_steps * 4)
    except UcError:
        status = "crashed"
    finish(_partial(uc, every))
    pc = uc.reg_read(A.UC_ARM_REG_PC) & ~1
    if status == "normal" and (len(steps) > max_steps or pc in addrs):
        status = "hung"
    final = snapshot(uc)
    final["pc"] = pc
    return Trace(steps, final, status, bytes(uc.mem_read(RAM, RAM_SZ)), clobbered, count[0], ret)


@dataclass
class Programs:
    orig: list
    patched: list
    pads: set
    patched_addrs: set            # converted instructions
    monitors: dict[int, tuple[list[str], list[str]]]   # address -> (free regs, free flags)
    scope: str
    region: tuple[int, int] | None
    noalias: bool
    entry_points: list[int]
    watch: dict = field(default_factory=dict)


def load(s2: dict | str) -> Programs:
    if isinstance(s2, str):
        with open(s2) as fh:
            s2 = json.load(fh)
    if s2.get("stage") != 2:
        raise ValueError("not a Stage-2 JSON (python -m fault_prop.stage2 ... --json)")
    ver = s2.get("verification") or {}
    if not ver.get("ok"):
        first = (ver.get("patched") or ["(no verification record)"])[0]
        raise ValueError("the Stage-2 result failed its static verification "
                         f"(verification.ok is not true; first problem: {first}); the patched "
                         "program is not checked")
    region = tuple(s2["region"]) if s2["region"] else None
    if region is not None and region[1] + 2 in set(s2["pads"]):
        region = (region[0], region[1] + 2)
    orig = rebuild_insns(s2["instructions"])
    entries = s2.get("entry_points") or [orig[0].addr]
    return Programs(orig, rebuild_insns(s2["patched_instructions"]),
                    set(s2["pads"]), {p["addr"] for p in s2["patches"]},
                    {m["addr"]: (m["free_regs_after"], m.get("free_flags_after", []))
                     for m in s2["monitors"]},
                    s2["scope"], region, s2["noalias"], entries, watch_list(orig))


def _diff_regs(a: dict, b: dict, names) -> list[str]:
    return [r for r in names if a[r] != b[r]]


def first_difference(p: Programs, g: Trace, t: Trace, clobbered: bool) -> str | None:
    """None if the two runs agree on what the check compares; otherwise the first
    difference. g: original, t: patched (clobbered: free registers and flags
    overwritten)."""
    ts = [s for s in t.steps if s[0] not in p.pads]
    if g.status != t.status:
        return f"original run {g.status}, patched run {t.status}"
    full = g.status == "normal"
    gs = g.steps if full else g.steps[:-1]
    ts = ts if full else ts[:-1]
    inside = (lambda a: True) if p.region is None else (lambda a: p.region[0] <= a <= p.region[1])
    returned = full and g.final["pc"] == g.ret        # left by a return to the caller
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
        if p.scope == "region" and inside(ga):
            nxt = gs[n + 1][0] if n + 1 < len(gs) else None
            leaves = (nxt is not None and not inside(nxt)) or (nxt is None and full and not returned)
            if leaves:
                d = _diff_regs(gst, tst, FLAGS)
                if d:
                    return (f"step {n} ({ga:#x}): {d[0]} differs where control leaves the "
                            "region")
    if len(gs) != len(ts):
        return f"original ran {len(gs)} instructions, patched {len(ts)}"
    if full:
        if g.final["pc"] != t.final["pc"]:
            return f"exit address differs: {g.final['pc']:#x} vs {t.final['pc']:#x}"
        if g.ram != t.ram:
            off = next(i for i in range(len(g.ram)) if g.ram[i] != t.ram[i])
            return f"memory differs at the end, first at {RAM + off:#x}"
        if clobbered:
            names = RET_LIVE if returned else set(GPRS)
            names = [r for r in NONFLAG if r in names]
        else:
            names = NONFLAG
        d = _diff_regs(g.final, t.final, names)
        if d:
            return f"{d[0]} differs at the end: {g.final[d[0]]:#x} vs {t.final[d[0]]:#x}"
    return None


@dataclass
class Result:
    verdict: str
    trials: int = 0
    completed: int = 0            # the original run left the program normally
    partial: int = 0              # it raised an exception or hit the step limit
    clobbers: int = 0
    first: str = ""               # first difference
    note: str = ""
    covered: set = field(default_factory=set)            # patched instructions, completed trials
    covered_partial: set = field(default_factory=set)    # ... run only in partial trials
    monitored: set = field(default_factory=set)          # monitor points, completed trials
    monitored_partial: set = field(default_factory=set)
    entries: dict = field(default_factory=dict)          # entry -> trials started there
    nzcv: set = field(default_factory=set)               # NZCV values used

    def summary(self, p: Programs) -> str:
        def cover(done, part, total, what):
            s = f"{len(done)} of {len(total)} {what}"
            missing = sorted(set(total) - done)
            if missing:
                s += "; not run: " + ", ".join(f"{a:#x}" for a in missing[:6]) + \
                    (" ..." if len(missing) > 6 else "")
            only = sorted(part - done)
            if only:
                s += "; only in partial trials: " + ", ".join(f"{a:#x}" for a in only[:6])
            return s
        ents = ", ".join(f"{a:#x} ({n})" for a, n in sorted(self.entries.items()))
        nz = ("all 16 values" if len(self.nzcv) == 16 else
              "set: " + ", ".join(nzcv_text(v) for v in sorted(self.nzcv)))
        return (f"Trials:                      {self.trials:6d}  (entry points: {ents}; "
                f"flags at entry: {nz})\n"
                f"Completed equivalent trials: {self.completed:6d}\n"
                f"Partial equivalent trials:   {self.partial:6d}  (the original run raised an "
                f"exception or hit the step limit)\n"
                f"Patched instructions covered by completed trials: "
                f"{cover(self.covered, self.covered_partial, p.patched_addrs, 'patched instructions')}\n"
                f"Monitor points covered by completed trials:       "
                f"{cover(self.monitored, self.monitored_partial, p.monitors, 'monitor points')}"
                f" ({self.clobbers} overwrites)")

    def verdict_line(self) -> str:
        return {"PASS": "PASS: no difference observed",
                "MISMATCH": f"MISMATCH: {self.first}",
                "INCONCLUSIVE": ("INCONCLUSIVE: no completed trial ran a patched instruction or "
                                 "a monitor point"),
                "UNSUPPORTED": f"UNSUPPORTED: {self.note}"}[self.verdict]


def compare_state(p: Programs, start: int, init: dict, ram: bytes, nzcv: int,
                  rng: random.Random, max_steps: int, res: Result) -> str | None:
    g = run(p.orig, start, init, ram, nzcv, max_steps, watch=p.watch)
    t = run(p.patched, start, init, ram, nzcv, max_steps, watch=p.watch)
    c = run(p.patched, start, init, ram, nzcv, max_steps, clobber=p.monitors, rng=rng,
            watch={i.addr: [] for i in p.patched})
    res.trials += 1
    res.entries[start] = res.entries.get(start, 0) + 1
    res.nzcv.add(nzcv)
    hit = {a for a, _, _ in t.steps if a in p.patched_addrs}
    done = g.status == "normal"
    res.completed += done
    res.partial += not done
    (res.covered if done else res.covered_partial).update(hit)
    (res.monitored if done else res.monitored_partial).update(c.clobbered)
    res.clobbers += c.overwrites
    d = first_difference(p, g, t, False)
    if d:
        return "patched run: " + d
    d = first_difference(p, g, c, True)
    if d:
        return "patched run with free registers and flags overwritten: " + d
    return None


def check(s2, trials: int = 100, seed: int = 1, max_steps: int = 20000,
          init: dict | None = None, mem_words: dict | None = None,
          entries: list[int] | None = None, nzcv: list[int] | None = None
          ) -> tuple[Result, Programs]:
    """Random trials, or one chosen state (init / mem_words given). entries / nzcv
    restrict the entry points and NZCV values (default: all)."""
    p = load(s2)
    res = Result("PASS")
    problem = stub_overlap(p.orig, STUB) or stub_overlap(p.patched, STUB)
    if problem:
        return Result("UNSUPPORTED", note=problem), p
    starts = list(entries) if entries else list(p.entry_points)
    bad = [a for a in starts if a not in {i.addr for i in p.orig}]
    if bad:
        raise ValueError(f"--entry {bad[0]:#x} is not an instruction address")
    flags = list(nzcv) if nzcv is not None else list(range(16))
    rng = random.Random(seed)
    states = []
    if init is not None or mem_words is not None:
        regs = {f"r{i}": 0 for i in range(13)}
        regs.update(init or {})
        regs.setdefault("sp", RAM + RAM_SZ - 0x100)
        ram = bytearray(RAM_SZ)
        for a, v in (mem_words or {}).items():
            ram[a - RAM: a - RAM + 4] = (v & 0xFFFFFFFF).to_bytes(4, "little")
        states = [(s, regs, bytes(ram), f) for s in starts for f in flags]
    else:
        rams = [random_ram(rng) for _ in range(min(trials, 8))]
        for t in range(trials):
            if p.noalias:
                regs = {f"r{i}": RAM + i * 0x1000 + 4 * rng.randrange(256) for i in range(13)}
            else:
                regs = {f"r{i}": RAM + 4 * rng.randrange(RAM_SZ // 4 - 64) for i in range(13)}
            for i in (2, 3, 5, 6, 7):
                if rng.random() < 0.5:
                    regs[f"r{i}"] = rng.randrange(8)
            regs["sp"] = RAM + RAM_SZ - 0x100
            start = starts[t % len(starts)]
            f = flags[(t // len(starts)) % len(flags)]
            states.append((start, regs, rams[t % len(rams)], f))
    for start, regs, ram, f in states:
        d = compare_state(p, start, regs, ram, f, rng, max_steps, res)
        if d:
            res.verdict = "MISMATCH"
            res.first = (f"trial {res.trials} (entry {start:#x}, flags set at entry: "
                         f"{nzcv_text(f)}): {d}")
            return res, p
    if not res.covered and not res.monitored:
        res.verdict = "INCONCLUSIVE"
    return res, p


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m fault_prop.stage2.validate",
                                 description="concrete differential check for Stage 2")
    ap.add_argument("stage2_json")
    ap.add_argument("--trials", type=int, default=100)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--max-steps", type=int, default=20000)
    ap.add_argument("--init", default="", metavar="r0=5,r1=3",
                    help="run one chosen state (other registers 0), no random trials")
    ap.add_argument("--mem", default="", metavar="ADDR=WORD,...",
                    help="32-bit words in RAM for the chosen state")
    ap.add_argument("--entry", type=lambda s: int(s, 16), action="append", default=[],
                    metavar="ADDR", help="start only at this entry point (hex; repeatable; "
                    "default: every entry point of the analysis)")
    ap.add_argument("--nzcv", action="append", default=[], metavar="V",
                    help="start only with these flags set: 0-15 (N=8 Z=4 C=2 V=1), letters "
                    "such as C or NZ, or none (repeatable; default: all 16 values)")
    a = ap.parse_args(argv)
    init = mem = None
    try:
        if a.init or a.mem:
            pairs = lambda text: [kv.split("=") for kv in text.split(",") if kv.strip()]  # noqa: E731
            init = {k.strip(): int(v, 0) for k, v in pairs(a.init)}
            mem = {int(k, 0): int(v, 0) for k, v in pairs(a.mem)}
        nz = [parse_nzcv(v) for v in a.nzcv] or None
        r, p = check(a.stage2_json, a.trials, a.seed, a.max_steps, init, mem, a.entry or None, nz)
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
