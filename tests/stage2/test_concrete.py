"""Stage 2 concrete tests (Unicorn).

    python -m pytest tests/stage2            (or: python tests/stage2/test_concrete.py)

Every snippet is run through Stage 1 and Stage 2, then the differential checker runs
the original and the patched program from random states (verdict as in the header,
PASS by default). The checker itself is tested on wrong patches: a conversion whose
flags reach a branch, one whose flags leave the region, and a live register listed
as free must each be found. Needs unicorn and arm-none-eabi binutils.
"""
from __future__ import annotations

import copy
import importlib.util
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

HAVE_UNICORN = importlib.util.find_spec("unicorn") is not None

from tests.runner import run_all                                  # noqa: E402
from tests.stage2.cases import SNIPPETS                           # noqa: E402
from tests.stage2.test_static import EXAMPLES, HAVE_BINUTILS, pipeline  # noqa: E402

if HAVE_UNICORN:
    from fault_prop.stage2 import validate                        # noqa: E402

RAM = 0x20000000


def need():
    if not HAVE_UNICORN:
        raise unittest.SkipTest("unicorn not installed (pip install unicorn)")
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")


def _snippet_test(name):
    def t():
        need()
        s = SNIPPETS[name]
        rc, _, d, _ = pipeline(s.path, s.stage1, s.stage2)
        assert rc == 0
        r, _ = validate.check(d, trials=40, seed=7)
        assert r.verdict == s.validate, f"{name}: {r.verdict_line()}"
    t.__name__ = f"test_validate_{name}"
    t.__doc__ = f"Unicorn check of snippet {name}: {SNIPPETS[name].validate}"
    return t


for _n in SNIPPETS:
    globals()[f"test_validate_{_n}"] = _snippet_test(_n)


def _force(d: dict, addr: int, new_hex: str) -> dict:
    """A copy of a Stage-2 result with the instruction at addr replaced (same size)."""
    d = copy.deepcopy(d)
    for i in d["patched_instructions"]:
        if i["addr"] == addr:
            assert len(i["bytes"]) == len(new_hex)
            i["bytes"] = new_hex
    d["patches"].append({"addr": addr, "old_bytes": "", "new_bytes": new_hex})
    return d


def test_checker_finds_flags_reaching_a_branch():
    """adds.w forced in place of the UNSAFE add.w of unsafe_branch_reader: with r5 = 0
    the cmp sets Z, the adds clears it, and bne goes the other way."""
    need()
    s = SNIPPETS["unsafe_branch_reader"]
    _, _, d, _ = pipeline(s.path, s.stage1)
    bad = _force(d, 0x08000004, "10f10101")                # adds.w r1, r0, #1
    r, _ = validate.check(bad, init={"r5": 0, "r4": RAM}, mem_words={RAM: 5})
    assert r.verdict == "MISMATCH" and "original runs" in r.first, r.verdict_line()
    r, _ = validate.check(bad, trials=60, seed=3)           # random states find it too
    assert r.verdict == "MISMATCH", r.verdict_line()


def test_checker_finds_flags_leaving_the_region():
    """muls forced at the end of the protected region (UNSAFE with --scope region): the
    flags differ where control leaves the region, although nothing in the snippet
    reads them."""
    need()
    s = SNIPPETS["scope_region"]
    _, _, d, _ = pipeline(s.path, s.stage1)
    bad = _force(d, 0x08000008, "4243" "00bf")             # muls r2, r0 ; nop
    bad["pads"] = [0x0800000a]
    for i in bad["patched_instructions"]:
        if i["addr"] == 0x08000008:
            i["bytes"], i["text"] = "4243", "muls r2, r0"
    k = next(n for n, i in enumerate(bad["patched_instructions"]) if i["addr"] == 0x08000008)
    bad["patched_instructions"].insert(k + 1, {"addr": 0x0800000a, "bytes": "00bf", "text": "nop",
                                               "func": None, "user_addr": None})
    r, _ = validate.check(bad, trials=40, seed=3)
    assert r.verdict == "MISMATCH" and "leaves the region" in r.first, r.verdict_line()


def test_checker_finds_live_register_listed_as_free():
    """r4 listed as free after adds.w r4 (it is read by the next instruction): the
    clobbering run stores a different value."""
    need()
    s = SNIPPETS["free_registers"]
    _, _, d, _ = pipeline(s.path, s.stage1)
    bad = copy.deepcopy(d)
    bad["monitors"][0]["free_regs_after"] = ["r4"]
    r, _ = validate.check(bad, trials=20, seed=3)
    assert r.verdict == "MISMATCH" and "free registers overwritten" in r.first, r.verdict_line()


def test_validate_poly_tomsg():
    """The paper example at the glitched load: original and patched program agree on
    random states (every converted instruction executed), also with the free
    registers overwritten after every monitor point."""
    need()
    for f, fault, noalias, trials in (("poly_tomsg_O0.dis", "0x2a", True, 15),
                                      ("poly_tomsg_O3.dis", "0xe", True, 40),
                                      ("poly_tomsg_O3.dis", "0xe", False, 40)):
        _, _, d, _ = pipeline(EXAMPLES / f, [["--fault", fault] + (["--noalias"] if noalias else [])])
        r, p = validate.check(d, trials=trials, seed=11)
        assert r.verdict == "PASS", f"{f}: {r.verdict_line()}"
        assert r.covered == p.patched_addrs and r.clobbers > 0, f"{f}: coverage {r.summary(p)}"


def test_validate_cli():
    """python -m fault_prop.stage2.validate: exit code 0 on PASS, 1 on MISMATCH."""
    need()
    import json
    s = SNIPPETS["convert_basic"]
    _, _, d, _ = pipeline(s.path, s.stage1)
    with tempfile.TemporaryDirectory() as tmp:
        good, bad = os.path.join(tmp, "good.json"), os.path.join(tmp, "bad.json")
        json.dump(d, open(good, "w"))
        b = copy.deepcopy(d)
        b["monitors"][0]["free_regs_after"] = ["r1"]       # r1 is stored next
        json.dump(b, open(bad, "w"))
        with redirect_stdout(io.StringIO()) as out:
            assert validate.main([good, "--trials", "10"]) == 0
            assert validate.main([bad, "--trials", "10"]) == 1
        assert "PASS: no difference observed" in out.getvalue()


if __name__ == "__main__":
    sys.exit(run_all(dict(globals())))
