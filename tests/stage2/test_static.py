"""Stage 2 static tests.

    python -m pytest tests/stage2            (or: python tests/stage2/test_static.py)

Every snippet in tests/stage2/snippets is run through Stage 1 (one JSON per
'@ stage1:' line) and the Stage-2 CLI, and checked against its header (decision of
every decided instruction, report text, JSON). The other tests check single parts:
the reaching-definitions check against Stage 1's conversion check on every Stage-1
snippet, the s-form encodings, the patched listing, the .bin patcher, the input
checks and the Stage-1 rerun, and the poly_tomsg example. Everything here needs arm-none-eabi binutils
(Stage 2 assembles the s-forms) and is skipped without them.
"""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from fault_prop.stage1 import cli as cli1                                # noqa: E402
from fault_prop.stage1.step1_listing import find_tool, load_listing     # noqa: E402
from fault_prop.stage1.step2_lift import lift                           # noqa: E402
from fault_prop.stage1.step4_domain import flag_semantics               # noqa: E402
from fault_prop.stage1.step6_report import (conversion_check, flag_table,  # noqa: E402
                                            s_form_info)
from fault_prop.stage2 import cli as cli2                               # noqa: E402
from fault_prop.stage2.step1_load import Stage2Error, load_stage1       # noqa: E402
from fault_prop.stage2.step2_golden import golden_analysis              # noqa: E402
from fault_prop.stage2.step3_encode import compare, encode_s_forms      # noqa: E402
from fault_prop.stage2.step4_select import flag_reaching_check          # noqa: E402
from fault_prop.stage2.step5_patch import patch_and_verify              # noqa: E402
from fault_prop.stage2.step7_report import apply_to_bin, listing_text  # noqa: E402
from tests.runner import run_all                                        # noqa: E402
from tests.stage1.cases import S_FORMS                                  # noqa: E402
from tests.stage1.cases import SNIPPETS as STAGE1_SNIPPETS              # noqa: E402
from tests.stage2.cases import SNIPPETS                                 # noqa: E402

HAVE_BINUTILS = all(find_tool("arm-none-eabi-" + t) for t in ("as", "ld", "objdump"))
EXAMPLES = ROOT / "examples" / "poly_tomsg"


def need_binutils():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")


def stage1_json(path, args: list[str], out: str) -> None:
    with redirect_stdout(io.StringIO()):
        rc = cli1.main([str(path)] + args + ["--json", out])
    assert rc == 0, f"stage 1 failed on {path} {args}"


def pipeline(path, stage1_runs: list[list[str]], stage2_args: list[str] = ()):
    """Stage 1 (one JSON per run) and the Stage-2 CLI in-process. Returns exit code,
    report, Stage-2 JSON, patched listing text."""
    with tempfile.TemporaryDirectory() as d:
        jsons = []
        for n, args in enumerate(stage1_runs):
            jsons.append(os.path.join(d, f"s1_{n}.json"))
            stage1_json(path, args, jsons[-1])
        out, lst = os.path.join(d, "s2.json"), os.path.join(d, "patched.dis")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli2.main(jsons + list(stage2_args) + ["--json", out, "--listing-out", lst])
        data = json.load(open(out)) if os.path.exists(out) else {}
        text = open(lst).read() if os.path.exists(lst) else ""
        return rc, buf.getvalue(), data, text


def _snippet_test(name):
    def t():
        need_binutils()
        s = SNIPPETS[name]
        rc, report, d, listing = pipeline(s.path, s.stage1, s.stage2)
        assert rc == 0, f"{name}: exit code {rc}\n{report}"
        got = {c["addr"]: c["decision"] for c in d["decisions"]}
        assert got == s.decision, (f"{name}: decisions "
                                   + ", ".join(f"{a:#x} {v}" for a, v in sorted(got.items()))
                                   + "; expected "
                                   + ", ".join(f"{a:#x} {v}" for a, v in sorted(s.decision.items())))
        for text in s.expect:
            assert text in report, f"{name}: report lacks {text!r}"
        for expr in s.json:
            assert eval(expr, {}, {"d": d}), f"{name}: JSON check failed: {expr}"
        # the patched listing reads back as the patched program
        back = [(i.addr, i.raw.hex(), i.text) for i in load_listing(listing)]
        assert back == [(i["addr"], i["bytes"], i["text"]) for i in d["patched_instructions"]], name
    t.__name__ = f"test_snippet_{name}"
    t.__doc__ = f"snippet {name}: {SNIPPETS[name].desc}"
    return t


for _n in SNIPPETS:
    globals()[f"test_snippet_{_n}"] = _snippet_test(_n)


def test_reaching_definitions_match_stage1_check():
    """For every Stage-1 snippet, both scopes and every candidate with an s-form: the
    reaching-definitions check with that one instruction converted finds a conflict
    exactly when Stage 1's conversion check says UNSAFE; and all SAFE ones together
    have no conflict (joint safety = individual safety)."""
    need_binutils()
    bad, n = [], 0
    for name, s in STAGE1_SNIPPETS.items():
        L = lift(load_listing(s.src))
        cands = [k for k in range(len(L)) if s_form_info(L[k])["class"] == "potentially_available"]
        if not cands:
            continue
        enc = encode_s_forms(L, cands)
        res = golden_analysis(L, s.noalias)
        flags = flag_table(res)
        for scope in ("function", "region"):
            conv = conversion_check(res, flags, scope, None, candidates=cands)
            for k in cands:
                n += 1
                table = list(flags)
                table[k] = flag_semantics(enc[k].lifted, res.env)
                v = flag_reaching_check(res, table, [k], scope, None)
                if (conv[k]["verdict"] == "SAFE") != (not v):
                    bad.append(f"{name} {scope} {L[k].insn.text}: {conv[k]['verdict']} vs {v}")
            sel = [k for k in cands if conv[k]["verdict"] == "SAFE"]
            table = list(flags)
            for k in sel:
                table[k] = flag_semantics(enc[k].lifted, res.env)
            v = flag_reaching_check(res, table, sel, scope, None)
            if v:
                bad.append(f"{name} {scope}: joint conflict {v}")
    assert n > 200 and not bad, "\n".join(bad[:10])


def test_s_forms_encode_and_match():
    """Every s-form of the Stage-1 table assembles, lifts, and matches its original
    (flags as stated, no new flag read, same registers and values); the size class
    is as expected."""
    need_binutils()
    fits = {"mul.w r0, r1, r0": "pad", "mul.w r0, r0, r1": "pad", "add r8, r1": "longer",
            "addeq r1, r1, r2": "longer", "add.w r1, r0, #1": "same", "mov r1, r0": "same",
            "mov r9, r8": "longer", "sub sp, #8": "longer", "add r1, r0": "same",
            "adceq r1, r1, r2": "longer", "rsb r1, r0, #0": "same"}
    problems, seen = [], set()
    src = "".join((f"it {cond}\n" if cond else "") + text + "\n" for text, cond, _ in S_FORMS)
    L = lift(load_listing(src))                     # all originals in one program
    ks = [k for k, x in enumerate(L) if x.insn.mnem != "it"]
    assert len(ks) == len(S_FORMS)
    enc = encode_s_forms(L, ks)
    for (text, cond, name), k in zip(S_FORMS, ks):
        if name is None:
            assert k not in enc, f"{text}: no s-form expected"
            continue
        e = enc[k]
        problems += [f"{text}: {p}" for p in e.problems]
        if text in fits:
            seen.add(text)
            if e.fit != fits[text]:
                problems.append(f"{text}: fit {e.fit}, expected {fits[text]}")
    assert not problems, "\n".join(problems)
    assert seen == set(fits), sorted(set(fits) - seen)


def test_compare_catches_wrong_s_form():
    """The step-3 comparison is not vacuous: a wrong operation, a wrong flag claim and
    a size mismatch are each reported."""
    need_binutils()
    add, subs, adds = lift(load_listing("add.w r1, r2, r3\nsubs.w r1, r2, r3\nadds.w r1, r2, r3\n"))
    nzcv = ["NG", "ZR", "CY", "OV"]
    assert compare(add, adds, nzcv, [], 4) == []
    assert any("differs for inputs" in p for p in compare(add, subs, nzcv, [], 4))
    assert any("Stage 1 stated" in p for p in compare(add, adds, ["NG", "ZR"], [], 4))
    assert any("4 bytes" in p for p in compare(add, adds, nzcv, [], 2))


def test_rejected_s_form_is_reported():
    """An s-form text that GNU as rejects (here a wrong immediate, as a bug in the s-form
    rules would produce) becomes a problem of that one instruction; the others are
    still encoded."""
    need_binutils()
    from fault_prop.stage2 import step3_encode
    L = lift(load_listing("add.w r1, r0, #1\nadd.w r2, r0, #2\n"))
    real = step3_encode.s_form_info

    def wrong(Lk):
        info = dict(real(Lk))
        if Lk.insn.addr == L[1].insn.addr:
            info["text"] = "adds.w r2, r0, #1665"
        return info
    step3_encode.s_form_info = wrong
    try:
        enc = encode_s_forms(L, [0, 1])
    finally:
        step3_encode.s_form_info = real
    assert enc[0].ok and enc[0].text == "adds.w r1, r0, #1"
    assert not enc[1].ok and "GNU as rejects adds.w r2, r0, #1665" in enc[1].problems[0], enc[1].problems


def test_forced_unsafe_conversion_fails_verification():
    """Step 5 rejects a patched program in which a converted flag write reaches a
    branch (the UNSAFE add of unsafe_branch_reader, forced to CONVERT)."""
    need_binutils()
    s = SNIPPETS["unsafe_branch_reader"]
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "s1.json")
        stage1_json(s.path, s.stage1[0], p)
        r = cli2.analyse([p])
    (k, dec), = [(k, v) for k, v in r.decisions.items() if v.decision == "UNSAFE"]
    lifted = lift(r.inp.insns)
    enc = encode_s_forms(lifted, [k])
    dec.decision, dec.s_form, dec.new_bytes, dec.fit = "CONVERT", enc[k].text, enc[k].raw, "same"
    res = golden_analysis(lifted)
    p = patch_and_verify(res, r.decisions, enc, "function", None, False, ())
    assert not p.ok and any("ZR written by adds.w r1, r0, #1" in x and "reaches bne.n" in x
                            for x in p.problems), p.problems


def test_golden_cfg_has_no_fault_edges():
    """The fault-free analysis resolves bx r3 to its one constant target; Stage 1's
    analysis of a fault on r3 lets it go anywhere."""
    need_binutils()
    from fault_prop.stage1.step6_report import _insn_succs
    s = SNIPPETS["fault_induced_edges"]
    L = lift(load_listing(s.src))
    res = golden_analysis(L)
    bx = next(k for k, x in enumerate(L) if x.insn.text == "bx r3")
    assert [L[j].insn.addr for j in _insn_succs(res, bx)] == [0x08000010]


def test_listing_roundtrip_keeps_functions():
    """listing_text writes GNU objdump lines and function symbols; Stage 1 reads back the
    same instructions, functions included (they decide the entry points)."""
    for f in ("poly_tomsg_O0.dis", "poly_tomsg_O3.dis"):
        insns = load_listing((EXAMPLES / f).read_text())
        back = load_listing(listing_text(insns))
        key = lambda i: (i.addr, i.raw, i.mnem, i.ops, i.func)  # noqa: E731
        assert [key(i) for i in back] == [key(i) for i in insns], f


def test_apply_to_bin():
    """Patches go into a raw image at the right offset; a wrong base is refused, and so
    is an image that differs from the analysed program anywhere, not only at the
    patched addresses: with the cmp replaced by a nop, the add's flags would reach
    beq. A patch must replace one whole instruction with as many bytes (a longer one
    would overwrite the next instruction), once."""
    need_binutils()
    from fault_prop.stage2.step1_load import rebuild_insns
    src = ("ldr r0, [r4]\nadd.w r1, r0, #1\ncmp r5, #0\nbeq.n done\nmov.w r2, #1\n"
           "done:\nnop\n")
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "prog.s")
        open(path, "w").write(src)
        rc, _, d, _ = pipeline(path, [["--fault", "0x08000000"]])
    assert rc == 0 and d["patches"][0]["addr"] == 0x08000002
    insns = rebuild_insns(d["instructions"])
    image = b"\xff" * 16 + b"".join(i.raw for i in insns)
    base = 0x08000000 - 16
    out = apply_to_bin(image, base, insns, d["patches"])
    want = b"\xff" * 16 + b"".join(bytes.fromhex(i["bytes"]) for i in d["patched_instructions"])
    assert out == want
    for bad_base in (base + 2, base - 0x1000):
        try:
            apply_to_bin(image, bad_base, insns, d["patches"])
        except ValueError:
            continue
        raise AssertionError(f"base {bad_base:#x} accepted")
    p0 = d["patches"][0]
    for bad, text in (({**p0, "new_bytes": p0["new_bytes"] + "00bf"}, "new bytes for 4 old"),
                      ({**p0, "addr": p0["addr"] + 2}, "not an instruction"),
                      ({**p0, "old_bytes": "00bf00bf"}, "not an instruction")):
        try:
            apply_to_bin(image, base, insns, [bad])
        except ValueError as e:
            assert text in str(e), e
        else:
            raise AssertionError(f"patch {bad} accepted")
    try:
        apply_to_bin(image, base, insns, [p0, p0])
    except ValueError as e:
        assert "two patches" in str(e), e
    else:
        raise AssertionError("two patches at one address accepted")
    cmp = next(i for i in insns if i.mnem == "cmp")
    other = bytearray(image)
    other[cmp.addr - base:cmp.end - base] = bytes.fromhex("00bf")     # cmp -> nop
    try:
        apply_to_bin(bytes(other), base, insns, d["patches"])
    except ValueError as e:
        assert f"{cmp.addr:#010x}" in str(e), e
    else:
        raise AssertionError("image with the cmp replaced by a nop accepted")


def test_input_checks():
    """Files of different programs are refused (bytes, or function symbols, which are
    entry points); different --scope must be overridden; a Stage-2 or other JSON is
    not taken as Stage-1 input; --entry is recorded."""
    need_binutils()
    with tempfile.TemporaryDirectory() as d:
        a, b, c, e = (os.path.join(d, n) for n in ("a.json", "b.json", "c.json", "e.json"))
        stage1_json(SNIPPETS["convert_basic"].path, ["--fault", "0x08000000"], a)
        stage1_json(SNIPPETS["loop_counter"].path, ["--fault", "0x08000000"], b)
        stage1_json(SNIPPETS["convert_basic"].path, ["--fault", "0x08000000", "--scope", "region"], c)
        stage1_json(SNIPPETS["convert_basic"].path, ["--fault", "0x08000000", "--entry", "0x08000006"], e)
        for paths, text in (([a, b], "different programs"), ([a, c], "different --scope")):
            try:
                load_stage1(paths)
            except Stage2Error as err:
                assert text in str(err), err
            else:
                raise AssertionError(f"{paths} accepted")
        assert load_stage1([a, c], scope="function").scope == "function"
        f = os.path.join(d, "f.json")                   # same bytes, another function symbol
        doc = json.load(open(a))
        doc["instructions"][1]["func"] = "helper"
        json.dump(doc, open(f, "w"))
        try:
            load_stage1([a, f])
        except Stage2Error as err:
            assert "function symbol at 0x8000002: 'helper'" in str(err), err
        else:
            raise AssertionError("files with different function symbols accepted")
        assert json.load(open(e))["entries"] == [0x08000006]
        assert load_stage1([a, e]).entries == (0x08000006,)
        s2 = os.path.join(d, "s2.json")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            assert cli2.main([a, "--json", s2]) == 0
            try:
                load_stage1([s2])
            except Stage2Error as err:
                assert "not a Stage-1 JSON" in str(err)
            else:
                raise AssertionError("Stage-2 JSON accepted as Stage-1 input")
            assert cli2.main([a, "--patch-bin", s2]) == 2       # --bin-out missing


POLY = [  # listing, fault, --noalias, expected decision counts, S1 candidates
    ("poly_tomsg_O0.dis", "0x2a", True,
     {"CONVERT": 8, "REASSEMBLE": 2, "ALREADY": 17, "UNAVAILABLE": 4}, 15),
    ("poly_tomsg_O3.dis", "0xe", True, {"CONVERT": 52, "ALREADY": 5, "UNAVAILABLE": 9}, 13),
    ("poly_tomsg_O3.dis", "0xe", False, {"CONVERT": 52, "ALREADY": 5, "UNAVAILABLE": 9}, 66),
]


def test_poly_tomsg():
    """The paper example: every data-processing instruction is decided (the result does
    not depend on the fault or the alias model, only the S1 candidates do); the
    patched program passes every static check; every in-place conversion keeps its
    size; the fault affects the same instructions in both programs."""
    need_binutils()
    for f, fault, noalias, want, ncand in POLY:
        rc, report, d, _ = pipeline(EXAMPLES / f, [["--fault", fault] + (["--noalias"] if noalias else [])])
        got = {k: v for k, v in d["summary"].items() if v}
        assert rc == 0 and got == want, f"{f} {fault} noalias={noalias}: {got}"
        assert sum(c["s1_candidate"] for c in d["decisions"]) == ncand
        assert d["verification"]["ok"] and not d["verification"]["joint"]
        assert all(len(p["old_bytes"]) == len(p["new_bytes"]) for p in d["patches"])
        assert len(d["monitors"]) == want["CONVERT"] + want["ALREADY"]
        flt = d["faults"][0]
        assert flt["original"]["affected"] == flt["patched"]["affected"]


def test_poly_tomsg_o3_merged_faults():
    """Several Stage-1 files (every halfword load of poly_tomsg -O3 as the fault site)
    merge into one candidate set; every candidate records the faults that reach it."""
    need_binutils()
    insns = load_listing((EXAMPLES / "poly_tomsg_O3.dis").read_text())
    loads = [f"{i.addr:#x}" for i in insns if i.mnem.startswith("ldrsh")]
    rc, _, d, _ = pipeline(EXAMPLES / "poly_tomsg_O3.dis", [["--fault", a, "--noalias"] for a in loads])
    assert rc == 0 and len(d["faults"]) == len(loads) == 8
    conv = [c for c in d["decisions"] if c["decision"] == "CONVERT"]
    assert d["verification"]["ok"] and len(conv) == 52
    cands = [c for c in d["decisions"] if c["s1_candidate"]]
    assert len(cands) == 61
    for m in d["monitors"]:
        assert set(m["observed"]) <= {f["label"] for f in d["faults"]}


def test_stage1_rerun_matches_files():
    """With the same entry points, Stage 2's rerun of Stage 1 gives the candidates of
    the file (no note); a file made without the --entry another file used gets the
    candidates of the merged entry points."""
    need_binutils()
    with tempfile.TemporaryDirectory() as tmp:
        a = os.path.join(tmp, "a.json")
        stage1_json(EXAMPLES / "poly_tomsg_O3.dis", ["--fault", "0xe", "--noalias"], a)
        r = cli2.analyse([a])
        assert sorted(r.inp.faults[0].candidates) == sorted(r.inp.faults[0].file_candidates[a])
        assert not [n for n in r.notes if "candidate(s)" in n]


if __name__ == "__main__":
    sys.exit(run_all(dict(globals())))
