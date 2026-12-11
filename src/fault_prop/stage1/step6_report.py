"""Step 6 - classify, print, and export.

S1 = affected instructions that are arithmetic / data-processing (the fault site
first, if it is one and can run). For each one this step records what Stage 2 needs:
    op          base operation ('add', 'sub', 'and', ...)
    flags now   flags the instruction already writes (from P-code)
    s-form      s_form_info(): decided from the operands with the ARMv7-M encoding rules
                'already'                sets flags now (adds, cmp, tst, ...): a free monitor
                'potentially_available'  a flag-setting form with the same operands exists:
                                         its exact text, size, and must/may flag writes are
                                         given (addw r1, r0, #128 -> adds.w r1, r0, #128;
                                         mov r1, r0 -> movs r1, r0 writes NZ only)
                'unavailable'            none exists, with the reason (addw #1665: not a
                                         modified immediate; mla, ubfx: no S form; MULS only
                                         as 16-bit with low registers outside IT; sp/pc rules)
                'operand_dependent'      operands not recognised: left to Stage 2
    IT-cond     executes under an IT condition (16-bit forms do not set flags there)
    convert     conversion check: SAFE / UNSAFE (the new flag writes reach a reader of the
                original program; reasons list the reader and any may-writers on the way)
"""
from __future__ import annotations

import json
import re

from .step1_listing import ListingError, load_listing
from .step2_lift import FLAG_REGS, lift
from .step3_cfg import EXIT
from .step4_domain import _REGMAP, Env, _span, exec_insn, flag_semantics, reg_vn
from .step5_slice import SliceResult

_COND = "eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al"
WITH_S = {"adc", "add", "and", "asr", "bic", "eor", "lsl", "lsr", "mov", "mul", "mvn",
          "neg", "orn", "orr", "ror", "rrx", "rsb", "sbc", "sub"}
COMPARE = {"cmn", "cmp", "teq", "tst"}
NO_S = {
    "addw", "subw", "movw", "movt", "mla", "mls", "umull", "smull", "umlal", "smlal", "umaal",
    "sdiv", "udiv", "ubfx", "sbfx", "bfi", "bfc", "rbit", "rev", "rev16", "revsh", "clz",
    "uxtb", "uxth", "sxtb", "sxth", "uxtab", "uxtah", "sxtab", "sxtah", "uxtb16", "sxtb16",
    "uxtab16", "sxtab16", "ssat", "usat", "ssat16", "usat16", "qadd", "qsub", "qdadd",
    "qdsub", "qadd16", "qadd8", "qsub16", "qsub8", "qasx", "qsax", "sadd16", "sadd8",
    "ssub16", "ssub8", "sasx", "ssax", "uadd16", "uadd8", "usub16", "usub8", "uasx", "usax",
    "shadd16", "shadd8", "shsub16", "shsub8", "shasx", "shsax", "uhadd16", "uhadd8",
    "uhsub16", "uhsub8", "uhasx", "uhsax", "uqadd16", "uqadd8", "uqsub16", "uqsub8",
    "uqasx", "uqsax", "smulbb", "smulbt", "smultb", "smultt", "smulwb", "smulwt", "smlabb",
    "smlabt", "smlatb", "smlatt", "smlawb", "smlawt", "smlad", "smladx", "smlsd", "smlsdx",
    "smlald", "smlaldx", "smlsld", "smlsldx", "smlalbb", "smlalbt", "smlaltb", "smlaltt",
    "smuad", "smuadx", "smusd", "smusdx", "smmul", "smmulr", "smmla", "smmlar", "smmls",
    "smmlsr", "usad8", "usada8", "sel", "pkhbt", "pkhtb"}
_BASES = sorted(WITH_S | COMPARE | NO_S, key=len, reverse=True)
_SUFFIX = re.compile(rf"^(s?)({_COND})?$")


def classify_mnemonic(mnem: str) -> dict:
    m = mnem.lower()
    width = ""
    if m.endswith((".w", ".n")):
        m, width = m[:-2], m[-2:]
    for base in _BASES:
        if m.startswith(base):
            mm = _SUFFIX.match(m[len(base):])
            if mm:
                group = "with_s" if base in WITH_S else "compare" if base in COMPARE else "no_s"
                return {"arith": True, "op": base, "group": group,
                        "s_suffix": bool(mm.group(1)), "cond": mm.group(2) or "", "width": width}
    return {"arith": False, "op": m, "group": "", "s_suffix": False, "cond": "", "width": width}


# ------------------------------------------------------------------ flag-setting form (s-form)

_REGNUM = {f"r{i}": i for i in range(16)}
_REGNUM.update(sb=9, sl=10, fp=11, ip=12, sp=13, lr=14, pc=15)
_SHIFT_RE = re.compile(r"^(lsl|lsr|asr|ror)\s+#(\d+)$|^rrx$")
_ARITH = {"add", "sub", "adc", "sbc", "rsb", "neg", "addw", "subw"}
_LOGIC = {"and", "orr", "eor", "bic", "orn"}
_SHIFTS = {"lsl", "lsr", "asr", "ror"}


def modified_imm(v: int) -> tuple[bool, bool]:
    """Thumb-2 modified immediate (ThumbExpandImm): (encodable, writes C).
    0x000000XY, 0x00XY00XY, 0xXY00XY00, 0xXYXYXYXY keep C; an 8-bit value 1bcdefgh
    rotated into bits [k+7:k] (k = 1..24) sets C to bit 31 of the constant."""
    v &= 0xFFFFFFFF
    if v <= 0xFF:
        return True, False
    b0, b1 = v & 0xFF, (v >> 8) & 0xFF
    if (b0 and v == b0 * 0x00010001) or (b1 and v == b1 * 0x01000100) or (b0 and v == b0 * 0x01010101):
        return True, False
    for k in range(1, 25):
        if (v >> k) << k == v and v >> k <= 0xFF and (v >> (k + 7)) & 1:
            return True, True
    return False, False


def _parse_ops(ops: str):
    """'r1, r2, r0, lsl #1' -> (regs [1, 2, 0], imm None, shift 'lsl #1'); None if the
    operands are not a plain data-processing operand list."""
    regs, imm, shift = [], None, None
    for tok in (t.strip().lower() for t in ops.split(",")):
        if tok in _REGNUM and imm is None and shift is None:
            regs.append(_REGNUM[tok])
        elif tok.startswith("#") and imm is None and shift is None:
            try:
                imm = int(tok[1:], 0) & 0xFFFFFFFF
            except ValueError:
                return None
        elif _SHIFT_RE.match(tok) and shift is None and imm is None:
            shift = tok
        else:
            return None
    return regs, imm, shift


def _rn(r: int) -> str:
    return {13: "sp", 14: "lr", 15: "pc"}.get(r, f"r{r}")


def s_form_info(L) -> dict:
    """Can this instruction be replaced by its flag-setting form, and what would that
    form write? Decided from the encoding rules of ARMv7-M (Thumb-2), checked against
    GNU as and the lifted s-form in tests/stage1/test_static.py.

    class  'already'               sets flags now (adds, cmp, tst, ...): a free monitor
           'potentially_available' a flag-setting form with the same operands exists
           'unavailable'           none exists (mla, ubfx, addw #1665, an sp/pc operand
                                   the S form does not allow, ...); 'note' says why
           'operand_dependent'     operands not recognised: left to Stage 2
    name, text  mnemonic and full instruction of the s-form (with the IT condition)
    size   encoding size of the s-form; the same size as the original whenever possible
    must / may  flags the s-form writes always / only sometimes (C of LSLS Rd, Rm, Rs
           with a zero shift amount; every flag under an IT condition)
    """
    ins = L.insn
    cls = classify_mnemonic(ins.mnem)
    out = {"class": "unavailable", "name": None, "text": None, "size": None,
           "must": [], "may": [], "note": ""}
    if not cls["arith"]:
        out["note"] = "not a data-processing instruction"
        return out
    if cls["group"] == "compare" or L.flags_written or cls["s_suffix"]:
        out["class"] = "already"
        return out
    op = cls["op"]
    if cls["group"] == "no_s" and op not in ("addw", "subw", "movw"):
        out["note"] = f"{op} has no flag-setting form"
        return out
    parsed = _parse_ops(ins.ops)
    if parsed is None:
        out["class"], out["note"] = "operand_dependent", f"operands '{ins.ops}' not recognised"
        return out
    regs, imm, shift = parsed
    in_it, cond, size = L.conditional, cls["cond"], len(ins.raw)

    def no(why: str) -> dict:
        out["note"] = why
        return out

    if 15 in regs:
        return no("uses pc")
    low = all(r < 8 for r in regs)
    small = None                       # operands of a 16-bit flag-setting form, if one exists
    c_must, c_may = False, False
    nzcv = False
    if op in ("mov", "mvn", "movw"):
        if len(regs) == 2 and imm is None:                     # mov Rd, Rm{, shift}
            rd, rm = regs
            if 13 in regs:
                return no("the flag-setting form does not allow sp")
            ops3 = [_rn(rd), _rn(rm)] + ([shift] if shift else [])
            c_must = shift is not None
            if low and not in_it and shift is None:
                small = ops3
            if op == "mov" and shift:          # objdump prints lsl.w as mov.w Rd, Rm, lsl #n
                op = shift.split()[0]
                ops3 = [_rn(rd), _rn(rm)] + ([shift.split()[1]] if op != "rrx" else [])
        elif len(regs) == 1 and imm is not None:               # mov Rd, #imm
            rd = regs[0]
            if rd == 13:
                return no("the flag-setting form does not allow sp")
            ok, c = modified_imm(imm)
            if not ok:
                return no(f"#{imm} is not a Thumb-2 modified immediate")
            c_must = c
            ops3 = [_rn(rd), f"#{imm}"]
            if op == "mov" and rd < 8 and imm <= 0xFF and not in_it:
                small = ops3
        else:
            return no(f"operands '{ins.ops}' not recognised")
        base = "mov" if op == "movw" else op
    elif op in _SHIFTS or op == "rrx":
        if 13 in regs:
            return no("the flag-setting form does not allow sp")
        if op == "rrx":
            if len(regs) != 2:
                return no(f"operands '{ins.ops}' not recognised")
            rd, rm = regs
            ops3, c_must, base = [_rn(rd), _rn(rm)], True, "rrx"
        else:
            base = op
            if imm is not None:                                # lsl Rd, Rm, #n / lsl Rdn, #n
                rd, rm = (regs * 2)[:2] if len(regs) == 1 else regs
                ops3, c_must = [_rn(rd), _rn(rm), f"#{imm}"], True
                if low and not in_it and op != "ror":
                    small = ops3
            else:                                              # lsl Rd, Rn, Rm / lsl Rdn, Rm
                rd, rn, rm = ([regs[0]] + regs) if len(regs) == 2 else regs
                ops3, c_may = [_rn(rd), _rn(rn), _rn(rm)], True
                if low and not in_it and rd == rn:
                    small = [_rn(rd), _rn(rm)]
    elif op == "mul":
        rd, rn, rm = ([regs[0]] + regs) if len(regs) == 2 else regs
        if not (all(r < 8 for r in (rd, rn, rm)) and not in_it and rd in (rn, rm)):
            return no("MULS exists only as a 16-bit encoding: low registers, Rd equal to "
                      "an operand, outside an IT block")
        other = rn if rd == rm else rm
        out.update({"class": "potentially_available", "name": "muls",
                    "text": f"muls {_rn(rd)}, {_rn(other)}, {_rn(rd)}", "size": 2,
                    "must": ["NG", "ZR"], "may": []})
        return out
    elif op in _ARITH or op in _LOGIC:
        base = {"addw": "add", "subw": "sub"}.get(op, op)
        nzcv = op in _ARITH
        if op == "neg":                                        # neg Rd, Rm = rsb Rd, Rm, #0
            base, imm = "rsb", 0
        if len(regs) == 1 and imm is not None:
            regs = regs * 2                                    # add Rdn, #imm
        elif len(regs) == 2 and imm is None:
            if base in ("add", "and", "orr", "eor") and regs[1] == 13:
                regs = [regs[0], 13, regs[0]]                  # add Rdm, sp (commutative)
            else:
                regs = [regs[0]] + regs                        # add Rdn, Rm
        if len(regs) == 2 and imm is not None:
            rd, rn = regs
            if base in ("add", "sub") and rn == 13:
                pass                                           # adds.w Rd, sp, #const
            elif 13 in regs:
                return no("the flag-setting form does not allow sp here")
            ok, c = modified_imm(imm)
            if not ok:
                return no(f"#{imm} is not a Thumb-2 modified immediate")
            c_must = c and not nzcv
            ops3 = [_rn(rd), _rn(rn), f"#{imm}"]
            if base == "rsb" and imm == 0 and low and not in_it:
                small = ops3
        elif len(regs) == 3 and imm is None:
            rd, rn, rm = regs
            if rm == 13:
                return no("the flag-setting form does not allow sp as the second operand")
            if base in ("add", "sub") and rn == 13:
                if rd == 13 and shift and not re.match(r"lsl #[0-3]$", shift):
                    return no("adds sp, sp, Rm allows only lsl #0-3")
            elif 13 in (rd, rn):
                return no("the flag-setting form does not allow sp here")
            c_must = shift is not None and not nzcv
            ops3 = [_rn(rd), _rn(rn), _rn(rm)] + ([shift] if shift else [])
            if low and not in_it and shift is None:
                if base in ("add", "sub"):
                    small = ops3
                elif base in ("adc", "sbc", "and", "orr", "eor", "bic") and rd == rn:
                    small = [_rn(rd), _rn(rm)]
        else:
            return no(f"operands '{ins.ops}' not recognised")
    else:
        return no(f"{op} has no flag-setting form")

    if small is not None and size == 2:
        name, text_ops, ssize = f"{base}s", small, 2
    else:
        name, text_ops, ssize = f"{base}s.w", ops3, 4
    mnem = f"{base}s{cond}" + (".w" if ssize == 4 else "")
    must = ["NG", "ZR"] + (["CY", "OV"] if nzcv else ["CY"] if c_must else [])
    may = ["CY"] if c_may else []
    if base in ("adc", "sbc"):                    # new C depends on the carry in
        must, may = ["NG", "ZR", "OV"], ["CY"]
    if in_it:                                                  # condition false: unchanged
        must, may = [], [f for f in FLAG_REGS if f in must + may]
    out.update({"class": "potentially_available", "name": name,
                "text": f"{mnem} {', '.join(text_ops)}", "size": ssize,
                "must": must, "may": may})
    return out


def s_form(cls: dict, flags_now: list[str], ops: str = "") -> str:
    """Coarse class from the mnemonic alone (kept for callers without the lifted
    instruction); s_form_info() decides from the operands."""
    if cls["group"] == "compare" or flags_now or cls["s_suffix"]:
        return "already"
    if cls["group"] == "with_s" or cls["op"] in ("addw", "subw", "movw"):
        return "potentially_available"
    return "unavailable"


def s1(res: SliceResult) -> list[int]:
    """S1 by propagation: arithmetic instructions whose original outputs may differ
    (the affected ones), the fault site first if it is one and can run."""
    out = [k for k in res.affected() if classify_mnemonic(res.lifted[k].insn.mnem)["arith"]]
    if res.fault_reachable and classify_mnemonic(res.lifted[res.fault_idx].insn.mnem)["arith"]:
        out = [res.fault_idx] + out
    return out


def _lift_s_forms(res: SliceResult, ks: list[int], tool_dir=None) -> dict:
    """Lift the flag-setting forms of instructions ks (assembled with GNU as, each
    after its IT when it is predicated). {} if the assembler is not available."""
    lines, order = [], []
    for k in ks:
        L = res.lifted[k]
        info = s_form_info(L)
        if L.conditional:
            lines.append(f"it {classify_mnemonic(L.insn.mnem)['cond']}")
        lines.append(info["text"])
        order.append(k)
    if not lines:
        return {}
    try:
        insns = load_listing("\n".join(lines) + "\n", tool_dir=tool_dir)
    except ListingError:
        return {}
    lifted = [M for M in lift(insns) if not M.insn.mnem.lower().startswith("it")]
    return dict(zip(order, lifted)) if len(lifted) == len(order) else {}


def s_observation(res: SliceResult, tool_dir=None) -> dict[int, dict]:
    """S1 by observation: arithmetic instructions whose flags, once in flag-setting
    form, may differ between the golden and the faulty run. The s-form (or the
    instruction itself, if it sets flags already) is run through the transfer
    function on the abstract state in front of the instruction, with the fault
    seeded if it is the fault site and forced if it is control-dependent on a
    tainted decision.

    At the fault site the model decides: --model data is a fault in the computation
    (result and flags of the s-form differ), --model skip leaves the flags stale
    (they differ), --model regs corrupts the named registers after write-back (the
    flags come from the correct computation and differ only if a flag is named).

    This differs from S1 by propagation both ways: and.w r1, r2, r0, lsl #1 with a
    clean r2 = 0 has a clean result (not propagated), but ANDS.W sets C from r0
    (observed). Returns {k: {"flags": tainted flags, "exact": False if GNU as was not
    available and the flags were taken as tainted whenever an input is}}."""
    L = res.lifted
    env = res.env or Env(set())
    cands = []
    for k, st in res.before.items():
        cls = classify_mnemonic(L[k].insn.mnem)
        if cls["arith"] and s_form_info(L[k])["class"] in ("already", "potentially_available"):
            cands.append(k)
    need = [k for k in cands if s_form_info(L[k])["class"] == "potentially_available"]
    sforms = _lift_s_forms(res, need, tool_dir)
    out: dict[int, dict] = {}
    for k in sorted(cands):
        info = s_form_info(L[k])
        M = L[k] if info["class"] == "already" else sforms.get(k)
        seed = res.model if k == res.fault_idx else None
        force = k in res.control_from
        if M is not None:
            st = res.before[k].copy()
            exec_insn(M, st, env, seed, res.seed_regs, force=force)
            writes = [f for f in FLAG_REGS if f in M.reg_writes]
            tainted = [f for f in writes if any(b in st.rt for b in range(*_span(f)))]
            exact = True
        else:                                   # no assembler: any tainted input counts
            st = res.before[k]
            inputs = any(st.reg_tainted(reg_vn(n)) for n in L[k].reg_reads if n in _REGMAP)
            writes = [f for f in FLAG_REGS if f in info["must"] + info["may"]]
            if inputs or force or seed in ("data", "skip"):
                tainted = writes
            elif seed == "regs":                # write-back fault: only named flags
                tainted = [f for f in writes if f in res.seed_regs]
            else:
                tainted = []
            exact = False
        if tainted:
            out[k] = {"flags": tainted, "exact": exact}
    return out


# ------------------------------------------------------------------ flags and conversion safety

def flag_table(res: SliceResult) -> list[dict[str, list[str]]]:
    """flag_semantics for every instruction. External calls follow AAPCS: the callee
    does not read the flags and the caller cannot rely on them afterwards, so a call
    writes all four; a conditional call (blvs inside an IT), or an indirect call whose
    callee may be code of the snippet (blx r3 with an unknown target), only may write
    them; the flags then flow on into the possible internal callees."""
    env = res.env or Env(set())
    out = []
    for L in res.lifted:
        sem = flag_semantics(L, env)
        if L.kind in ("call", "callind") and L.insn.addr not in env.internal_calls:
            if L.conditional or L.insn.addr in env.mixed_calls:
                sem = {"effective_read": sem["effective_read"], "must_write": [],
                       "may_write": list(FLAG_REGS), "preserved": []}
            else:
                sem = {"effective_read": sem["effective_read"], "must_write": list(FLAG_REGS),
                       "may_write": [], "preserved": []}
        out.append(sem)
    return out


def _insn_succs(res: SliceResult, k: int) -> list[int]:
    cfg = res.cfg
    b = cfg.block_of[k]
    blk = cfg.blocks[b]
    pos = blk.index(k)
    if pos + 1 < len(blk):
        return [blk[pos + 1]]
    return [EXIT if s == EXIT else cfg.blocks[s][0] for s in cfg.succ[b]]


def _may_hint(L, cls: dict, env=None) -> str:
    if L.kind == "callind" and env is not None and L.insn.addr in env.mixed_calls:
        return ("when its target is inside the snippet (only an external callee clobbers "
                "the flags)")
    if L.conditional:
        if L.kind in ("call", "callind"):
            return "when its IT condition is false (an executed call clobbers the flags)"
        return "when its IT condition is false"
    if cls["op"] in _SHIFTS and "#" not in L.insn.ops:
        return "when the shift amount is zero"
    return "on some executions"


def _returns_to_caller(res: SliceResult, k: int) -> bool:
    e = res.effects.get(k)
    return bool(e and e.ind_caller and not e.ind_unknown and not e.ind_targets
                and not e.ind_corrupt)


def conversion_check(res: SliceResult, flags: list[dict], scope: str = "function",
                     region: tuple[int, int] | None = None,
                     live_at_exit: bool | None = None,
                     candidates: list[int] | None = None) -> dict[int, dict]:
    """For each S1 candidate that is not flag-setting yet: does a flag-setting form
    exist (s_form_info), and would the flags it writes reach a reader in the original
    program? A flag is followed forward until an instruction must-writes it; a
    may-writer (LSLS Rd, Rm, Rs; anything under an IT condition; a conditional call)
    does not stop it. A return to the snippet's caller makes the flags dead (AAPCS);
    a conditional return (bxvs lr) only on its return edge.

    scope 'function'  the listing is a whole function: leaving it (falling off the
                      end, a branch outside) is its end, the flags are dead there
    scope 'region'    the protected region is cut out of a larger function: wherever
                      control leaves the region, the code after it may read the flags
    region            (first, last) instruction address of the protected region inside
                      the listing (default: the whole listing). Only instructions in
                      the region are conversion candidates. With scope 'function',
                      code of the listing after the region is followed as usual.
    live_at_exit      old switch: True = scope 'region'
    candidates        instructions to check (default: S1 by propagation; the report
                      passes S1 by propagation and by observation together)

    verdict  SAFE / UNSAFE / UNAVAILABLE (no flag-setting form; 'note' says why) /
             UNDECIDED (operands not recognised)"""
    if live_at_exit is not None:
        scope = "region" if live_at_exit else "function"
    if scope not in ("function", "region"):
        raise ValueError("scope must be 'function' or 'region'")
    L = res.lifted

    def inside(j: int) -> bool:
        return region is None or region[0] <= L[j].insn.addr <= region[1]

    out: dict[int, dict] = {}
    for k in (s1(res) if candidates is None else candidates):
        if not inside(k):
            continue
        info = s_form_info(L[k])
        if info["class"] == "already":
            continue
        rec = {"s_form": info["name"], "s_form_text": info["text"], "s_form_size": info["size"],
               "must_write": info["must"], "may_write": info["may"],
               "writes": [f for f in FLAG_REGS if f in info["must"] + info["may"]],
               "note": info["note"], "reasons": []}
        if info["class"] != "potentially_available":
            rec["verdict"] = "UNAVAILABLE" if info["class"] == "unavailable" else "UNDECIDED"
            out[k] = rec
            continue
        for f in rec["writes"]:
            seen: set[int] = set()
            queue = [(j, ()) for j in _insn_succs(res, k)]
            found = None
            while queue and found is None:
                j, mays = queue.pop(0)
                if j == EXIT or not inside(j):
                    if scope == "region":
                        found = ("region_exit", None if j == EXIT else j, mays)
                    if j == EXIT or scope == "region":
                        continue
                if j in seen:
                    continue
                seen.add(j)
                if f in flags[j]["effective_read"]:
                    found = ("read", j, mays)
                    break
                if f in flags[j]["must_write"]:
                    continue
                nm = mays + ((j,) if f in flags[j]["may_write"] else ())
                nxt = _insn_succs(res, j)
                if L[j].kind == "return" and _returns_to_caller(res, j):
                    nxt = [x for x in nxt if x != EXIT]   # flags are dead after a return
                queue.extend((x, nm) for x in nxt)
            if found is None:
                continue
            what, j, mays = found
            via = "; ".join(
                f"{L[m].insn.text} ({L[m].insn.addr:#x}) may leave {f} unchanged "
                f"{_may_hint(L[m], classify_mnemonic(L[m].insn.mnem), res.env)} "
                f"[must-write {','.join(flags[m]['must_write']) or '-'}, may-write "
                f"{','.join(flags[m]['may_write']) or '-'}, preserved "
                f"{','.join(flags[m]['preserved']) or '-'}]" for m in mays)
            if what == "read":
                txt = f"{f} is read by {L[j].insn.text} ({L[j].insn.addr:#x})"
            else:
                txt = (f"{f} may be live at region exit ("
                       + (f"control leaves the region to {L[j].insn.text} at {L[j].insn.addr:#x}"
                          if j is not None else "the end of the snippet")
                       + "; the code after the region may read it)")
            rec["reasons"].append({"flag": f, "kind": what,
                                   "reader": None if j is None else L[j].insn.addr,
                                   "may_preserve": [L[m].insn.addr for m in mays],
                                   "text": txt + (f"; {via}" if via else "")})
        rec["verdict"] = "UNSAFE" if rec["reasons"] else "SAFE"
        out[k] = rec
    return out


def _why(res: SliceResult, k: int) -> str:
    e = res.effects.get(k)
    parts = []
    if e and e.reads_tainted:
        parts.append("data: " + ", ".join(sorted(e.reads_tainted)))
    if k in res.control_from:
        parts.append("control: " + ", ".join(
            f"{res.lifted[d].insn.addr:#x}" for d in sorted(res.control_from[k])))
    if e and e.decision_tainted:
        parts.append("branch decision")
    if e and e.call_tainted:
        parts.append("call inputs")
    return "; ".join(parts) or "-"


def print_cfg(res: SliceResult) -> None:
    """Blocks and their successors (fault-induced edges included)."""
    cfg, L = res.cfg, res.lifted
    print(f"Control-flow graph: {len(cfg.blocks)} blocks (EXIT = leaves the snippet)")
    for b, blk in enumerate(cfg.blocks):
        first, last = L[blk[0]].insn, L[blk[-1]].insn
        rng = f"{first.addr:#010x}" + (f"..{last.addr:#010x}" if len(blk) > 1 else "")
        print(f"  B{b:<3} {rng:<22} ends with: {last.text}")
        for n, sb in enumerate(cfg.succ[b], 1):
            tgt = "EXIT" if sb == EXIT else f"B{sb} {L[cfg.blocks[sb][0]].insn.addr:#010x}  {L[cfg.blocks[sb][0]].insn.text}"
            print(f"        successor {n}: {tgt}")
    print()


def s1_candidates(res: SliceResult, prop: list[int], obs: dict) -> list[int]:
    """S1 by propagation and by observation together, the fault site first."""
    out = sorted(set(prop) | set(obs))
    if res.fault_idx in out:
        out = [res.fault_idx] + [k for k in out if k != res.fault_idx]
    return out


def print_report(res: SliceResult, show_all: bool = False, show_pcode: bool = False,
                 scope: str = "function", region: tuple[int, int] | None = None,
                 show_cfg: bool = False, tool_dir: str | None = None) -> None:
    L = res.lifted
    f = L[res.fault_idx].insn
    alias = ("no-alias (distinct base pointers assumed disjoint)" if res.noalias
             else "conservative (distinct base pointers may alias; --noalias to assume disjoint)")
    print("Stage 1 - forward slice of a faulted instruction")
    print(f"  fault       : [{f.idx}] {f.addr:#010x}  {f.text}"
          + ("" if res.fault_reachable else "   (UNREACHABLE)"))
    print(f"  model       : {res.model}" + (f" {','.join(res.seed_regs)}" if res.seed_regs else ""))
    print(f"  corrupts    : {' '.join(res.seed_desc) or '(nothing architectural)'}")
    print(f"  alias model : {alias}")
    print(f"  scope       : {scope}" + (f", protected region {region[0]:#010x}..{region[1]:#010x}"
                                       if region else ""))
    print(f"  blocks/loops: {len(res.cfg.blocks)} blocks, "
          f"{len(res.cyclic)} in loops, {res.rounds} control round(s)")
    print()
    if show_cfg:
        print_cfg(res)

    aff = res.affected()
    head = [res.fault_idx] if res.fault_reachable else []
    rows = range(len(L)) if show_all else head + aff
    title = "All instructions" if show_all else "Affected instructions"
    print(f"{title}: {len(aff)} affected of {len(L)}")
    if rows:
        w = max([len(L[k].insn.text) for k in rows] + [11])
        print(f"  {'idx':>4}  {'address':<10}  {'instruction':<{w}}  why")
    for k in rows:
        ins = L[k].insn
        mark = ">" if k == res.fault_idx else ("*" if L[k].sleigh_cy_suspect or L[k].sleigh_lsr32_fixed else " ")
        why = ("FAULT SITE" + ("" if res.fault_reachable else " (unreachable)")
               if k == res.fault_idx else (_why(res, k) if res.is_affected(k) else ""))
        print(f" {mark}{k:>4}  {ins.addr:#010x}  {ins.text:<{w}}  {why}")
        if show_pcode and (k in aff or k == res.fault_idx):
            for op in L[k].ops:
                print(f"{'':>20}| {op}")
    print()

    prop = s1(res)
    obs = s_observation(res, tool_dir)
    s = s1_candidates(res, prop, obs)
    flags = flag_table(res)
    conv = conversion_check(res, flags, scope, region, candidates=s)
    print(f"S1 - arithmetic instructions: {len(prop)} by propagation (original output may "
          f"differ), {len(obs)} by observation (flags of the s-form may differ)"
          + ("; fault site marked >" if s and s[0] == res.fault_idx else ""))
    if any(not o["exact"] for o in obs.values()):
        print("  (GNU as not found: observation counts every s-form flag of an instruction "
              "with a tainted input)")
    if s:
        w = max(len(L[k].insn.text) for k in s)
        print(f"  {'idx':>4}  {'address':<10}  {'instruction':<{w}}  {'op':<6} "
              f"{'flags now':<12} {'s-form':<22} {'IT-cond':<8} {'prop':<5} {'obs':<12} convert")
        for k in s:
            ins = L[k].insn
            cls = classify_mnemonic(ins.mnem)
            fl = L[k].flags_written
            mark = ">" if k == res.fault_idx else ("*" if L[k].sleigh_cy_suspect or L[k].sleigh_lsr32_fixed else " ")
            c = conv.get(k)
            outside = region is not None and not region[0] <= ins.addr <= region[1]
            cv = ("outside region" if outside else "-" if c is None else
                  f"{c['s_form']}: {c['verdict']}" if c["s_form"] else c["verdict"])
            ob = ",".join(obs[k]["flags"]) if k in obs else "-"
            print(f" {mark}{k:>4}  {ins.addr:#010x}  {ins.text:<{w}}  {cls['op']:<6} "
                  f"{(','.join(fl) or '-'):<12} {s_form_info(L[k])['class']:<22} "
                  f"{'yes' if L[k].conditional else 'no':<8} {'yes' if k in prop else 'no':<5} "
                  f"{ob:<12} {cv}")
        if conv:
            print()
            print("Conversion check (flags the s-form writes vs. flag liveness in the original program)")
            for k in s:
                c = conv.get(k)
                if c is None:
                    continue
                if not c["s_form"]:
                    print(f"  {L[k].insn.addr:#010x}  {L[k].insn.text}: {c['verdict']} ({c['note']})")
                    continue
                size = "" if c["s_form_size"] == len(L[k].insn.raw) else \
                    f", {len(L[k].insn.raw)} -> {c['s_form_size']} bytes"
                print(f"  {L[k].insn.addr:#010x}  {L[k].insn.text} -> {c['s_form']}: "
                      f"{c['verdict']}   ({c['s_form_text']}{size})")
                print(f"      newly written flags: {', '.join(c['must_write']) or '-'}"
                      + (f"; may write: {', '.join(c['may_write'])}" if c["may_write"] else ""))
                for r in c["reasons"]:
                    print(f"      {r['text']}")
    print()
    print(f"Tainted at snippet exit: {' '.join(res.exit_regs) or '-'}"
          + (f"  |  memory: {' '.join(res.exit_mem)}" if res.exit_mem else ""))
    for wmsg in res.warnings:
        print(f"note: {wmsg}")


def to_json(res: SliceResult, path: str, scope: str = "function",
            region: tuple[int, int] | None = None, tool_dir: str | None = None,
            entries: tuple[int, ...] = ()) -> None:
    """entries: the --entry addresses of the run (Stage 2 reruns the analysis and
    needs the same entry points)."""
    L = res.lifted
    prop = s1(res)
    obs = s_observation(res, tool_dir)
    flags = flag_table(res)
    cands = s1_candidates(res, prop, obs)
    conv = conversion_check(res, flags, scope, region, candidates=cands)
    in_region = [k for k in cands if region is None or region[0] <= L[k].insn.addr <= region[1]]
    recs = []
    for k, Lk in enumerate(L):
        ins = Lk.insn
        e = res.effects.get(k)
        cls = classify_mnemonic(ins.mnem)
        recs.append({
            "idx": k, "addr": ins.addr, "addr_hex": f"{ins.addr:#010x}",
            "user_addr": ins.user_addr, "bytes": ins.raw.hex(), "text": ins.text,
            "func": ins.func, "fault_site": k == res.fault_idx,
            "affected": res.is_affected(k),
            "why": {
                "data_inputs": sorted(e.reads_tainted) if e else [],
                "control_from": [L[d].insn.addr for d in sorted(res.control_from.get(k, ()))],
                "decision_tainted": bool(e and e.decision_tainted),
                "call_tainted": bool(e and e.call_tainted),
            },
            "arith": cls, "s_form": s_form_info(Lk),
            "flags_written_now": Lk.flags_written,
            "flags_effective_read": flags[k]["effective_read"],
            "flags_must_write": flags[k]["must_write"],
            "flags_may_write": flags[k]["may_write"],
            "flags_preserved": flags[k]["preserved"],
            "s1_propagation": k in prop,
            "s1_observation": obs.get(k),
            "conversion": conv.get(k),
            "reg_reads": sorted(Lk.reg_reads), "reg_writes": sorted(Lk.reg_writes),
            "kind": Lk.kind, "conditional": Lk.conditional,
            "block": res.cfg.block_of[k], "in_loop": res.cfg.block_of[k] in res.cyclic,
            "sleigh_cy_suspect": Lk.sleigh_cy_suspect,
            "sleigh_lsr32_fixed": Lk.sleigh_lsr32_fixed,
            "pcode": [str(op) for op in Lk.ops],
        })
    out = {
        "stage": 1,
        "fault": {"idx": res.fault_idx, "addr": L[res.fault_idx].insn.addr,
                  "text": L[res.fault_idx].insn.text, "model": res.model,
                  "seed_regs": list(res.seed_regs), "corrupts": res.seed_desc},
        "noalias": res.noalias,
        "entries": [a & ~1 for a in entries],   # --entry addresses (besides the defaults)
        "scope": scope, "region": list(region) if region else None,
        "affected": res.affected(),
        "fault_reachable": res.fault_reachable,
        "output": ([res.fault_idx] if res.fault_reachable else []) + res.affected(),
        "S1": cands,                      # = S1_candidates
        "S1_candidates": cands,           # by propagation or by observation, fault site first
        "S1_propagation": prop,           # original output may differ
        "S1_observation": sorted(obs),    # flags of the s-form may differ
        "S1_region_candidates": in_region,  # candidates inside --region (all without it)
        "exit_taint": {"regs": res.exit_regs, "mem": res.exit_mem},
        "warnings": res.warnings,
        "instructions": recs,
    }
    with open(path, "w") as fh:
        json.dump(out, fh, indent=2)
