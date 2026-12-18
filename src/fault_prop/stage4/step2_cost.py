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

Passes per call. A point's passes depend on the path a call takes, so Stage 3 gives
two counts: `golden_executions`, its passes in the fault-free run of every campaign
input (the average over them: the expected count per call for inputs drawn like the
campaign's), and `max_executions`, the most passes of any one symbolic path (the worst
case of a call, over every valid input). The sum over all paths (`executions`) is no
call's count and is not used. Dynamic cost per call = passes x hot path: `average` (the
default objective; integer-scaled by the number of fault-free runs, so the MILP is
exact) or `worst`. Static cost = hot-path bytes and instructions. The costs of the
probes add up (version 1: two probes at one point that could share a spill or a flag
save are counted twice, so the estimate is an upper bound there).

Decision code (rule). The OR of the chosen probes needs none: each check branches to
the handler. Any other rule records the probes that fired in a status word, and pays:

  fault-free (every call)  the word cleared at the entry (`push {r0, r1}; movw; movt;
                           mov.w r1, #0; str; pop`: 6 instructions, 18 bytes) and tested
                           once before the return (`push {r0, r1}; movw; movt; ldr; cbz
                           r0, ok; ...; ok: pop`: 6 when no probe fired): 12, plus 2
                           per further status word (one per 32 chosen probes)
  status update            each check branches to a cold stub of its own instead of
                           the handler (`push {r0, r1}; movw; movt; ldr; orr.w #bit; str;
                           pop {r0, r1}; b.w back`: 8 instructions, 24 bytes) that sets
                           the probe's bit: only when the probe fires (the hot path is
                           that of OR); worst case: every pass of every chosen probe
  classification           when some probe fired: one test per benign pattern (`cmp r0,
                           #w` or `bics.w r1, r0, #w`, and `beq ok`: 2 instructions, 3 when
                           w is not a Thumb-2 immediate, 4 above 16 bits), `b.w handler`
The MILP's objective adds the fault-free decision cost when the rule is not an OR;
the status updates and the classification run only when a probe fired (a fault, or a
false alarm), so they are reported (worst case) but not optimised.
"""
from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction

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
DECISION_FAULT_FREE = ENTRY[0] + EXIT_FAST[0]
CLOBBERED_BY_LOOKUP = {"N", "Z", "C"}
COST_MODES = ("average", "worst")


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
    static_instructions: int
    static_bytes: int
    spill: bool
    flags_saved: bool
    registers: int
    runs: int                      # fault-free runs counted (golden_executions)
    total_passes: int              # the point's passes over those runs
    max_passes: int                # most passes of one symbolic path (a call's worst case)
    observed_max: int              # most passes in one fault-free run

    @property
    def mean_passes(self) -> Fraction:
        return Fraction(self.total_passes, self.runs)

    @property
    def average(self) -> Fraction:
        """Expected dynamic instructions per call."""
        return self.hot_instructions * self.mean_passes

    @property
    def worst(self) -> int:
        return self.hot_instructions * self.max_passes

    def scaled(self, mode: str) -> int:
        """The MILP's integer cost: average x runs, or worst."""
        return self.hot_instructions * (self.total_passes if mode == "average"
                                        else self.max_passes)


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
    g = pt["golden_executions"]
    return ProbeCost(ins, ins, nb, spill, saved, regs, int(g["runs"]), int(g["total"]),
                     int(pt["max_executions"]), int(g["max"]))


def costs(data) -> tuple[dict[int, ProbeCost], int]:
    """Cost per probe, and the number of fault-free runs (the average's scale)."""
    out = {i: probe_cost(p, data.points[p["point"]]) for i, p in data.probes.items()}
    runs = {c.runs for c in out.values()}
    if len(runs) > 1:
        from .step1_load import Stage4Error
        raise Stage4Error(f"{data.path}: probe points counted over different fault-free runs "
                          f"({sorted(runs)})")
    return out, (runs.pop() if runs else 1)


def decision_fault_free(n_probes: int) -> int:
    """Per call, every call, of a rule other than OR over n_probes probes."""
    return DECISION_FAULT_FREE + PER_WORD[0] * ((n_probes + 31) // 32 - 1)


def _entry_cost(w: int) -> tuple[int, int]:
    """Instructions and bytes of one benign-pattern test (beq included)."""
    if thumb_imm(w):
        return 2, 8
    return (3, 12) if w <= 0xFFFF else (4, 16)


def decision_cost(form: str, kept: list[ProbeCost], benign: list[int]) -> dict:
    """Cost of the decision code of a rule: form 'or', 'whitelist' or 'subset'; kept =
    the chosen probes' costs; benign = the benign status-word values other than 0."""
    zero = {"status_words": 0, "fault_free_per_call": 0, "status_update_worst": 0,
            "classification_worst": 0, "worst_per_call": 0, "static_instructions": 0,
            "static_bytes": 0, "ram_bytes": 0}
    if form == "or":
        return zero
    n = len(kept)
    words = (n + 31) // 32
    extra = words - 1
    tests = [_entry_cost(w & MASK) for w in benign]
    ff = decision_fault_free(n)
    updates = STUB[0] * sum(c.max_passes for c in kept)
    classify = EXIT_FAST[0] + extra * PER_WORD[0] + sum(i for i, _ in tests) * words \
        + EXIT_TAIL[0]
    si = (ENTRY[0] + EXIT_FAST[0] + EXIT_TAIL[0] + extra * PER_WORD[0]
          + sum(i for i, _ in tests) * words + STUB[0] * n)
    sb = (ENTRY[1] + EXIT_FAST[1] + EXIT_TAIL[1] + extra * PER_WORD[1]
          + sum(b for _, b in tests) * words + STUB[1] * n)
    return {"status_words": words, "fault_free_per_call": ff, "status_update_worst": updates,
            "classification_worst": classify, "worst_per_call": ENTRY[0] + updates + classify,
            "static_instructions": si, "static_bytes": sb, "ram_bytes": 4 * words}
