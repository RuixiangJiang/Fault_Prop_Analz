"""Cost model (first version: an estimate from Stage 3's cost data; the code that
inserts the probes, and its exact cost, is the next step).

A probe's hot path is what every fault-free pass of its point executes:

    its instructions (Stage 3's lines)
  + the check: one conditional branch (`b<cond>.w`, 4 bytes) to the fault handler, or
    for a lookup check `mrs, lsr.w, movw, lsr.w, tst.w, beq.w` (6 instructions,
    24 bytes, 2 more registers) on the 16-bit benign mask
  + saving the flags when the probe's code overwrites flags live after the point
    (`mrs` before, `msr` after: 2 instructions, 8 bytes, 1 register); a passive
    probe's lookup already read them with its `mrs`: `msr` only (1, 4, 1 register)
  + spilling when the registers it needs are more than the point's free registers
    (`push.w` / `pop.w`: 2 instructions, 8 bytes).

Dynamic cost per call = executions of the point (Stage 3: passes over all symbolic
paths; per call when the function has one path) x hot-path instructions. Static cost
= hot-path bytes and instructions. The costs of the probes add up (version 1: two
probes at one point that could share a spill or a flag save are counted twice, so the
estimate is an upper bound there).

Decision code (rule) - the OR of the chosen probes needs none: each check branches to
the handler. Any other rule records the probes that fired in a status word: each
check branches to a cold stub of its own (`push {r0, r1}; movw; movt; ldr; orr.w
#bit; str; pop {r0, r1}; b.w back`: 8 instructions, 24 bytes) instead of the handler,
so the hot path is the same as for OR. The status word is cleared at the entry
(`push {r0, r1}; movw; movt; mov.w r1, #0; str; pop`: 6 instructions, 18 bytes) and
checked once before the return (`push {r0, r1}; movw; movt; ldr; cbz r0, ok` - a run
in which no probe fired leaves at once: 6 instructions with the `pop` - then one test
per benign pattern: `cmp r0, #w` (whitelist) or `bics.w r1, r0, #w` (subset test)
and `beq ok`, 2 instructions, 3 when w is not a Thumb-2 immediate (`movw r1, #w`
first), 4 above 16 bits (`movt` too); then `b.w handler`). One status word per 32
chosen probes (each word: one more `str`, one more `ldr` and `cbnz`).
"""
from __future__ import annotations

from dataclasses import dataclass

MASK = 0xFFFFFFFF
BRANCH = (1, 4)             # (instructions, bytes)
LOOKUP = (6, 24)
LOOKUP_REGS = 2
FLAG_SAVE = (2, 8)
FLAG_RESTORE = (1, 4)       # msr only: a passive probe's mrs already holds the flags
SPILL = (2, 8)
STUB = (8, 24)
ENTRY = (6, 18)
EXIT_FAST = (6, 14)         # push, movw, movt, ldr, cbz, pop
EXIT_TAIL = (1, 4)          # b.w handler
PER_WORD = (2, 6)           # another status word: str at entry; ldr + cbnz at exit
CLOBBERED_BY_LOOKUP = {"N", "Z", "C"}


def thumb_imm(v: int) -> bool:
    """v is a Thumb-2 modified immediate (ThumbExpandImm)."""
    v &= MASK
    if v <= 0xFF:
        return True
    b0, b1 = v & 0xFF, (v >> 8) & 0xFF
    if v == b0 * 0x00010001 or v == b1 * 0x01000100 or v == b0 * 0x01010101:
        return True
    hs, ls = v.bit_length() - 1, (v & -v).bit_length() - 1
    return hs - ls <= 7


@dataclass(frozen=True)
class ProbeCost:
    hot_instructions: int          # per fault-free pass of the point
    executions: int
    static_instructions: int
    static_bytes: int
    spill: bool
    flags_saved: bool
    registers: int

    @property
    def dynamic(self) -> int:
        return self.executions * self.hot_instructions


def probe_cost(p: dict, pt: dict) -> ProbeCost:
    lookup = p["check"] == "lookup"
    ins, nb = int(p["instructions"]), int(p["bytes"])
    ci, cb = LOOKUP if lookup else BRANCH
    ins, nb = ins + ci, nb + cb
    regs = len(p["scratch"]) + (LOOKUP_REGS if lookup else 0)
    live = set(pt["live_flags"])
    saved = False
    if p["lines"]:                                   # active: its own code sets flags
        clobbered = set(p["writes_flags"]) | (CLOBBERED_BY_LOOKUP if lookup else set())
        if clobbered & live:
            ins, nb, regs, saved = ins + FLAG_SAVE[0], nb + FLAG_SAVE[1], regs + 1, True
    elif lookup and CLOBBERED_BY_LOOKUP & live:      # passive: the lookup's tst
        ins, nb, regs, saved = ins + FLAG_RESTORE[0], nb + FLAG_RESTORE[1], regs + 1, True
    spill = regs > len(pt["free_regs"])
    if spill:
        ins, nb = ins + SPILL[0], nb + SPILL[1]
    return ProbeCost(ins, int(p["executions"]), ins, nb, spill, saved, regs)


def costs(data) -> dict[int, ProbeCost]:
    return {i: probe_cost(p, data.points[p["point"]]) for i, p in data.probes.items()}


def _entry_cost(w: int) -> tuple[int, int]:
    """Instructions and bytes of one benign-pattern test (beq included)."""
    if thumb_imm(w):
        return 2, 8
    return (3, 12) if w <= 0xFFFF else (4, 16)


def decision_cost(form: str, n_probes: int, benign: list[int]) -> dict:
    """Cost of the decision code of a rule: form 'or', 'whitelist' or 'subset';
    benign = the benign bit patterns (status-word values) other than 0."""
    if form == "or":
        return {"status_words": 0, "per_call_fault_free": 0, "per_call_worst": 0,
                "static_instructions": 0, "static_bytes": 0, "ram_bytes": 0}
    words = (n_probes + 31) // 32
    extra = words - 1
    tests = [_entry_cost(w & MASK) for w in benign]
    ff = ENTRY[0] + EXIT_FAST[0] + extra * PER_WORD[0]
    worst = ff + sum(i for i, _ in tests) * words + EXIT_TAIL[0]
    si = (ENTRY[0] + EXIT_FAST[0] + EXIT_TAIL[0] + extra * PER_WORD[0]
          + sum(i for i, _ in tests) * words + STUB[0] * n_probes)
    sb = (ENTRY[1] + EXIT_FAST[1] + EXIT_TAIL[1] + extra * PER_WORD[1]
          + sum(b for _, b in tests) * words + STUB[1] * n_probes)
    return {"status_words": words, "per_call_fault_free": ff, "per_call_worst": worst,
            "static_instructions": si, "static_bytes": sb, "ram_bytes": 4 * words}
