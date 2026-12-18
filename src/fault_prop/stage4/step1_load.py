"""Stage 4 input: a Stage 3 JSON with its campaign -> the detection data.

Each reached faulty run of every campaign is one row: its campaign, its input number t
and the input's fingerprint (its values), whether its output is wrong (the ground
truth: only the output decides) and the set of probes that flagged it (its
observation pattern). Runs are stored as an index into the list of distinct patterns,
so a campaign of millions of runs stays small.

Checked before anything is used (Stage4Error otherwise): Stage 3, with a campaign,
`ok` (no probe flagged a fault-free run, no detection without a fault: the rule
"never alarm on the all-zero pattern" then never alarms on a valid fault-free run,
since every probe's benign set holds every value valid inputs give); per probe and
point the fields the cost model reads (passes per call: `max_executions` and the
fault-free runs' `golden_executions`); per campaign the run fields read, looked up by
name in `run_fields`, in every run, known probe ids, a fingerprint for every input,
and the counts of all probes together (TP, FN, FP, TN) equal to the ones Stage 3
reported. A campaign is one (fault site,
fault model), named like "0x32 skip" (with the fault label too when two faults share
a site and a model).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

import numpy as np

RUN_FIELDS = ("t", "reached", "faulty", "detected_by")
PROBE_FIELDS = ("id", "point", "kind", "what", "lines", "check", "bytes", "instructions",
                "scratch", "scratch_free", "writes_flags", "live_flags", "executions",
                "family")
POINT_FIELDS = ("key", "text", "free_regs", "live_flags", "executions", "max_executions",
                "golden_executions")
NEWER = ("re-run Stage 3 (this version records passes per call and input fingerprints, "
         "which Stage 4 needs)")
# an independent campaign must agree on these settings (only the campaign seed and the
# number of inputs may differ)
SAME_SETTINGS = ("analysis_seed", "sample_seed", "samples", "timeout_ms", "fault_models",
                 "fault_regs", "max_steps", "probe_mode", "output_bits")
# what makes two probes the same check (an independent campaign must have the same)
SAME_PROBE = ("point", "kind", "reg", "what", "lines", "observe", "check", "benign_mask",
              "family")


class Stage4Error(Exception):
    pass


@dataclass(frozen=True)
class Campaign:
    name: str
    site: int
    model: str
    fault: str
    faults: tuple                           # the fault values (labels)
    fingerprints: tuple                     # per input t


@dataclass
class Data:
    """The detection matrix of one Stage 3 JSON (or a part of its runs)."""
    path: str
    sha256: str
    settings: dict
    probes: dict[int, dict]                 # id -> the probe's JSON
    points: dict[int, dict]                 # key -> the point's JSON
    campaigns: list[Campaign]
    pats: list[frozenset]                   # distinct observation patterns; pats[0] = {}
    run_pat: np.ndarray                     # per run: index into pats
    faulty: np.ndarray                      # per run: wrong output (positive)
    camp: np.ndarray                        # per run: index into campaigns
    t: np.ndarray                           # per run: the campaign's input number
    fp: np.ndarray                          # per run: the input's fingerprint (index into fps)
    fps: list[str]                          # distinct input fingerprints
    header: dict = field(default_factory=dict)   # domain, entry: what the runs depend on
    notes: list[str] = field(default_factory=list)

    def subset(self, keep: np.ndarray) -> "Data":
        """The same data restricted to the runs where keep is true."""
        return Data(self.path, self.sha256, self.settings, self.probes, self.points,
                    self.campaigns, self.pats, self.run_pat[keep], self.faulty[keep],
                    self.camp[keep], self.t[keep], self.fp[keep], self.fps, self.header,
                    list(self.notes))

    def counts(self, alarm_of_pattern: np.ndarray) -> list[dict]:
        """TP, FN, FP, TN per campaign of a detector given by its decision per pattern."""
        alarm = np.asarray(alarm_of_pattern, bool)[self.run_pat]
        out = []
        for i in range(len(self.campaigns)):
            s = self.camp == i
            P = int((self.faulty & s).sum())
            N = int((~self.faulty & s).sum())
            tp = int((alarm & self.faulty & s).sum())
            fp = int((alarm & ~self.faulty & s).sum())
            out.append({"tp": tp, "fn": P - tp, "fp": fp, "tn": N - fp})
        return out


def rates(c: dict) -> dict:
    """Counts with TPR and FPR (None without a denominator)."""
    P, N = c["tp"] + c["fn"], c["fp"] + c["tn"]
    return dict(c, P=P, N=N, tpr=c["tp"] / P if P else None,
                fpr=c["fp"] / N if N else None)


def _need(cond, path, msg):
    if not cond:
        raise Stage4Error(f"{path}: {msg}")


def campaign_names(path: str, camps: list[dict]) -> list[str]:
    key = [(c["site"], c["model"]) for c in camps]
    names = [f"{c['site']:#x} {c['model']}" if key.count(k) == 1 else f"{c['fault']} {c['model']}"
             for c, k in zip(camps, key)]
    dup = sorted({n for n in names if names.count(n) > 1})
    _need(not dup, path, f"campaigns not told apart by site, fault and model: {dup}")
    return names


def load(path: str) -> Data:
    try:
        raw = open(path, "rb").read()
        d = json.loads(raw)
    except (OSError, ValueError) as e:
        raise Stage4Error(f"{path}: cannot read the Stage 3 JSON: {e}")
    _need(isinstance(d, dict) and d.get("stage") == 3, path,
          f"not a Stage 3 JSON (stage {d.get('stage') if isinstance(d, dict) else None!r})")
    st = d.get("settings") or {}
    camps = d.get("campaigns") or []
    _need(st.get("campaign") and camps, path,
          "no campaign (run Stage 3 without --no-campaign: Stage 4 needs its detection matrix)")
    _need(d.get("ok") is True, path, "Stage 3 reported a problem (ok is false: a fault-free "
          "run was flagged or a run detected without a fault); fix that first")
    probes = {}
    for p in d.get("probes") or []:
        miss = [f for f in PROBE_FIELDS if f not in p]
        _need(not miss, path, f"probe {p.get('id')!r} lacks {miss}")
        _need(isinstance(p["id"], int) and p["id"] not in probes, path,
              f"probe id {p['id']!r} not an integer or given twice")
        probes[p["id"]] = p
    points = {}
    for q in d.get("points") or []:
        miss = [f for f in POINT_FIELDS if f not in q]
        _need(not miss, path, f"point {q.get('key')!r} lacks {miss}: {NEWER}")
        points[q["key"]] = q
    for p in probes.values():
        _need(p["point"] in points, path, f"probe {p['id']} at unknown point {p['point']}")
        _need(points[p["point"]]["golden_executions"] is not None, path,
              f"probe {p['id']}: its point has no fault-free pass counts")
    names = campaign_names(path, camps)
    pat_id: dict[frozenset, int] = {frozenset(): 0}
    pats = [frozenset()]
    fp_id: dict[str, int] = {}
    fps: list[str] = []
    run_pat, faulty, camp, ts, rfp = [], [], [], [], []
    for ci, c in enumerate(camps):
        fl = c.get("input_fingerprints")
        _need(isinstance(fl, list) and all(isinstance(x, str) for x in fl), path,
              f"campaign {names[ci]}: no input_fingerprints: {NEWER}")
        _need(c.get("golden_flagged_runs") == 0, path,
              f"campaign {names[ci]}: {c.get('golden_flagged_runs')} fault-free runs flagged")
        rf = c.get("run_fields")
        _need(isinstance(rf, list) and all(f in rf for f in RUN_FIELDS), path,
              f"campaign {names[ci]}: run_fields {rf!r} lack one of {RUN_FIELDS}")
        at = {f: rf.index(f) for f in RUN_FIELDS}
        runs = c.get("runs")
        _need(isinstance(runs, list), path, f"campaign {names[ci]}: no runs")
        n0 = len(run_pat)
        for r in runs:
            _need(isinstance(r, list) and len(r) == len(rf), path,
                  f"campaign {names[ci]}: run {r!r} does not match run_fields {rf}")
            if not r[at["reached"]]:
                continue
            det = r[at["detected_by"]]
            _need(isinstance(det, list) and all(p in probes for p in det), path,
                  f"campaign {names[ci]}: run flagged by unknown probes {det}")
            key = frozenset(det)
            if key not in pat_id:
                pat_id[key] = len(pats)
                pats.append(key)
            run_pat.append(pat_id[key])
            faulty.append(bool(r[at["faulty"]]))
            camp.append(ci)
            t = int(r[at["t"]])
            _need(0 <= t < len(fl), path, f"campaign {names[ci]}: run of input {t} without "
                  "a fingerprint")
            ts.append(t)
            rfp.append(fp_id.setdefault(fl[t], len(fp_id)))
            if len(fps) < len(fp_id):
                fps.append(fl[t])
        sm = c.get("summary") or {}
        f = np.array(faulty[n0:], bool)
        hit = np.array([run_pat[i] != 0 for i in range(n0, len(run_pat))], bool)
        mine = {"tp": int((f & hit).sum()), "fn": int((f & ~hit).sum()),
                "fp": int((~f & hit).sum()), "tn": int((~f & ~hit).sum())}
        theirs = {k: sm.get(k) for k in mine}
        _need(mine == theirs, path, f"campaign {names[ci]}: the runs give {mine}, Stage 3 "
              f"reported {theirs}")
    cs = [Campaign(n, c["site"], c["model"], c.get("fault", ""), tuple(c.get("faults") or ()),
                   tuple(c["input_fingerprints"])) for n, c in zip(names, camps)]
    notes = []
    if st.get("probe_mode") not in (None, "combined"):
        notes.append(f"the Stage 3 probes were built with --probe-mode {st.get('probe_mode')}: "
                     "the candidates are that set only (combined gives the larger set)")
    return Data(path, hashlib.sha256(raw).hexdigest(), st, probes, points, cs, pats,
                np.array(run_pat, np.int64), np.array(faulty, bool),
                np.array(camp, np.int64), np.array(ts, np.int64), np.array(rfp, np.int64),
                fps, {"domain": d.get("domain"), "entry": d.get("entry")}, notes)


def check_independent(a: Data, b: Data) -> None:
    """b must be another campaign of the very same analysis: the same probes, program,
    domain, entry and fault configuration (fault models, registers, fault values), and
    not the same runs: another file and another campaign seed (the number of inputs may
    differ). Inputs both campaigns drew are found by their fingerprints (overlap)."""
    how = ("run Stage 3 with the same program, domain and options (--seed included) and "
           "only another --campaign-seed")
    _need(a.sha256 != b.sha256, b.path, f"the same file as {a.path}: not an independent "
          f"test set ({how})")
    sa, sb = a.settings.get("seed"), b.settings.get("seed")
    _need(sa != sb, b.path, f"the same campaign seed as {a.path} ({sa}): the same runs ({how})")
    diff = [k for k in SAME_SETTINGS if a.settings.get(k) != b.settings.get(k)]
    if a.header.get("domain") != b.header.get("domain"):
        diff.append("domain")
    if a.header.get("entry") != b.header.get("entry"):
        diff.append("entry")
    if {k: (p["text"], p["executions"]) for k, p in a.points.items()} != \
            {k: (p["text"], p["executions"]) for k, p in b.points.items()}:
        diff.append("program (probe points)")
    _need(not diff, b.path, f"another analysis than {a.path}: {', '.join(diff)} differ ({how})")
    _need(set(a.probes) == set(b.probes), b.path,
          f"other probes than {a.path} ({len(b.probes)} vs {len(a.probes)}): {how}")
    for i, p in a.probes.items():
        q = b.probes[i]
        diff = [k for k in SAME_PROBE if p.get(k) != q.get(k)]
        _need(not diff, b.path, f"probe {i} differs from {a.path} in {diff}")
    mine = {c.name: c.faults for c in a.campaigns}
    for c in b.campaigns:
        if c.name in mine:
            _need(c.faults == mine[c.name], b.path, f"campaign {c.name}: other fault values "
                  f"than {a.path}")
