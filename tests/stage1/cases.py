"""Test data for stage 1.

snippets/*.s   one small program per file, with its expected result in a header of
               '@' comment lines (GNU as comments, so the file assembles as is):

    @ <what it shows>
    @ run: <stage-1 CLI arguments>              --fault 0x08000000 --noalias ...
    @ affected: <addresses> | none               expected affected instructions
    @ expect: <text>                             must appear in the CLI report (repeatable)
    @ json: <Python expression over d>           must hold for the JSON output d (repeatable)
    @ validate: <checker arguments>              run the concrete checker (needs unicorn)
    @ verdict: <text>                            must appear in its output (repeatable)
    @ random: PASS | INCONCLUSIVE | UNSUPPORTED  verdict of random trials (default PASS)

S_FORMS        instructions and their expected flag-setting form
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from pathlib import Path

SNIPPET_DIR = Path(__file__).resolve().parent / "snippets"


@dataclass
class Snippet:
    name: str
    path: Path
    src: str
    desc: str = ""
    run: list[str] = field(default_factory=list)
    affected: set[int] = field(default_factory=set)
    expect: list[str] = field(default_factory=list)
    json: list[str] = field(default_factory=list)
    validate: list[str] | None = None
    verdict: list[str] = field(default_factory=list)
    random: str = "PASS"
    # from the run arguments
    fault: int | None = None
    fault_index: int | None = None
    model: str = "data"
    regs: str = ""
    noalias: bool = False


_RUN = argparse.ArgumentParser(add_help=False)
_RUN.add_argument("--fault", type=lambda v: int(v, 16))
_RUN.add_argument("--fault-index", type=int)
_RUN.add_argument("--model", default="data")
_RUN.add_argument("--regs", default="")
_RUN.add_argument("--noalias", action="store_true")


def load_snippet(path: Path) -> Snippet:
    text = path.read_text()
    s = Snippet(path.stem, path, text)
    for line in text.splitlines():
        if not line.startswith("@ "):
            continue
        key, sep, val = line[2:].partition(": ")
        if not sep:
            if not s.desc:
                s.desc = line[2:]
            continue
        if key == "run":
            s.run = val.split()
        elif key == "affected":
            s.affected = set() if val.strip() == "none" else {int(a, 16) for a in val.split()}
        elif key in ("expect", "json", "verdict"):
            getattr(s, key).append(val)
        elif key == "validate":
            s.validate = val.split()
        elif key == "random":
            s.random = val.strip()
        elif not s.desc:
            s.desc = line[2:]
    a, _ = _RUN.parse_known_args(s.run)
    s.fault, s.fault_index, s.model, s.regs, s.noalias = (a.fault, a.fault_index, a.model,
                                                          a.regs, a.noalias)
    return s


SNIPPETS: dict[str, Snippet] = {p.stem: load_snippet(p) for p in sorted(SNIPPET_DIR.glob("*.s"))}


# (original instruction, IT condition or None, expected s-form name or None = unavailable)
S_FORMS = [
    ("mov r1, r0", None, "movs"), ("mov r9, r8", None, "movs.w"), ("mov.w r1, r0", None, "movs.w"),
    ("movne r1, r0", "ne", "movs.w"), ("mov.w r1, #0xff00", None, "movs.w"),
    ("mov.w r1, #0x20000000", None, "movs.w"), ("movne r1, #5", "ne", "movs.w"),
    ("movw r1, #128", None, "movs.w"), ("movw r1, #0x8000", None, "movs.w"), ("movw r1, #0x1234", None, None),
    ("mvn.w r1, r0", None, "mvns.w"), ("mvn r1, #0xff", None, "mvns.w"), ("mvn.w r1, r0, lsl #3", None, "mvns.w"),
    ("lsl.w r1, r0, #3", None, "lsls.w"), ("lsr.w r1, r0, #32", None, "lsrs.w"), ("asr.w r1, r0, #5", None, "asrs.w"),
    ("ror.w r1, r0, #7", None, "rors.w"), ("rrx r1, r0", None, "rrxs.w"), ("lsl.w r2, r6, r7", None, "lsls.w"),
    ("lslne r1, r1, r2", "ne", "lsls.w"), ("lslne r1, r0, #3", "ne", "lsls.w"),
    ("add.w r1, r0, #1", None, "adds.w"), ("addw r1, r0, #128", None, "adds.w"),
    ("addw r2, r0, #1665", None, None), ("subw r3, r0, #128", None, "subs.w"),
    ("subw r3, r0, #1665", None, None), ("add r8, r1", None, "adds.w"), ("add r1, r0", None, "adds"),
    ("add r0, sp, #8", None, "adds.w"), ("sub sp, #8", None, "subs.w"), ("add r1, sp", None, "adds.w"),
    ("add sp, r1", None, "adds.w"), ("add.w r1, r0, r2, lsl #2", None, "adds.w"),
    ("addeq r1, r1, r2", "eq", "adds.w"), ("addne r1, #200", "ne", "adds.w"), ("add r0, pc, #8", None, None),
    ("addw r1, sp, #16", None, "adds.w"), ("addw r1, sp, #1665", None, None),
    ("sub.w r1, r0, r2, asr #3", None, "subs.w"), ("adc.w r5, r4, r6", None, "adcs.w"),
    ("adceq r1, r1, r2", "eq", "adcs.w"), ("sbc.w r1, r2, #255", None, "sbcs.w"),
    ("rsb r1, r0, #0", None, "rsbs.w"), ("rsb r1, r0, #100", None, "rsbs.w"),
    ("rsbne r1, r0, #0", "ne", "rsbs.w"), ("rsb r1, r0, r2, lsl #4", None, "rsbs.w"),
    ("and.w r1, r2, r0, lsl #1", None, "ands.w"), ("and.w r1, r2, #0xff", None, "ands.w"),
    ("and.w r1, r2, #0xff000000", None, "ands.w"), ("orr.w r3, r3, #0x20000000", None, "orrs.w"),
    ("eor.w r1, r2, r3", None, "eors.w"), ("bic.w r1, r2, #3", None, "bics.w"), ("orn r1, r2, r3", None, "orns.w"),
    ("andeq r1, r1, r2", "eq", "ands.w"), ("orr.w r1, r2, r3, rrx", None, "orrs.w"),
    ("mul.w r0, r1, r0", None, "muls"), ("mul.w r0, r0, r1", None, "muls"), ("mul.w r0, r1, r2", None, None),
    ("mul.w r8, r1, r8", None, None), ("muleq r0, r1, r0", "eq", None), ("mla r8, r0, r1, r2", None, None),
]
