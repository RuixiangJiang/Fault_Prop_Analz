# Stage 4: the probes to insert and the detection rule

Stage 3 builds every probe it can and scores each in a fault campaign; together (any
probe alarms) they give the highest TPR Stage 3 reaches, with every probe's cost and
many false alarms. Stage 4 chooses which probes to insert and how their results
decide, with three goals in this order:

1. keep the TP of every fault model: all of Stage 3's, or all but a fraction delta;
2. the lowest FPR;
3. the lowest overhead.

A probe that adds no TP can still lower the FPR: with A flagging every faulty run and
half of the correct ones, and B every faulty run and one correct run A does not flag,
`A AND B` keeps the TPR with no false alarm, where A alone, B alone or `A OR B` cannot.
So the rule is chosen together with the probes, not after them.

```
python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json \
    --fault-models skip,reg-writeback --json s3.json
python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json \
    --fault-models skip,reg-writeback --campaign-seed 12 --json s3_test.json
python -m fault_prop.stage4 s3.json --validate s3_test.json --json s4.json
python -m fault_prop.stage4 s3.json --mode relaxed --eps 0.001      # 2-fold cross-validation
python -m fault_prop.stage4 s3.json --cost worst                    # the worst call's cost
```

## Input

A Stage 3 JSON with its campaign (default `--probe-mode combined`: the original and the
output-sensitive probes, the largest candidate set). From it: the probes with their
cost data, the points (free registers, live flags, passes per call: `max_executions`
and the fault-free runs' `golden_executions`) and the detection matrix: per reached
faulty run its campaign (one per fault site and fault model, named like `0x32 skip`),
its input (number and fingerprint), whether its output is wrong (positive) and the
probes that flagged it (its observation pattern). Checked first: a Stage 3 result with
a campaign and `ok` (no fault-free run flagged), the fields read, every flagged probe
known, a fingerprint for every input, and per campaign the counts of all probes
together equal to Stage 3's. A Stage 3 JSON without pass counts or fingerprints (before
this version) is refused: re-run Stage 3.

## Method

**Detectors.** A detector reads the bits of the probes it keeps, so it is a function
of the observation pattern projected onto them; it must be silent on the all-zero
pattern, which every fault-free run with a valid input has (Stage 3 proves every
probe's benign set over the whole domain), so no valid fault-free run ever alarms.
Three rule classes:

| class | rule | property |
|---|---|---|
| `or` | any kept probe fired | no decision code; one more fired probe never hides a fault |
| `monotone` | the fired kept probes are a subset of no benign pattern | one more fired probe never turns an alarm off |
| `arbitrary` (default) | the fired kept probes are not one of the benign patterns (whitelist) | the most expressive: the best FPR, also from rules like "A and not B" |

**Exact joint choice (MILP).** z_k = 1 iff probe k is kept, y_p = 1 iff the detector
alarms on observed pattern p. A rule exists exactly when every alarming pattern has
a kept probe set (`y_p <= sum_{k in p} z_k`) and two patterns with different decisions
differ on a kept probe: `|y_i - y_j| <= sum_{k : p_i(k) != p_j(k)} z_k` (arbitrary);
`y_i - y_j <= sum_{k : p_i(k) = 1, p_j(k) = 0} z_k` (monotone: an alarm is never a
subset of a silent pattern); `y_p = OR_{k in p} z_k` (or). The pair constraints are
added lazily: solve, add the pairs the solution violates, solve again until none is;
each is a constraint of the problem, so the result is optimal for all of them (the
monotone pairs are searched in blocks and at most 50,000 are added per round, so the
search never holds a patterns x patterns matrix). The decision code is paid for: u = 1
iff the rule is not an OR of the kept probes; with u = 0 the rule must be that OR
(`y_p >= z_k - u` for every kept probe k of p); the cost adds 12 instructions per call
when u = 1 (and 2 per further status word of 32 probes, an integer v). So an OR of one
dearer probe wins over A AND B when A + B + 12 costs more. Per campaign
`TP_m >= ceil((1 - delta) TP_m^max)` (TP^max: every probe together; `--mode` strict 0,
balanced 0.1 %, relaxed 1 %, exploratory 5 %, or `--delta`). Objectives in order, each
optimum fixed before the next: (1) the mean FPR over the campaigns (allowed up to the
optimum + `--eps`), (2) the dynamic cost per call, probes and decision code, (3) the
number of probes, (4) the mean FPR again (with eps > 0), (5) the highest mean TPR. The means are
exact (integer-scaled by the lcm of the denominators); a campaign without positives
(negatives) has no TPR (FPR) and is left out of that mean. Probes with equal columns
over the observed patterns are interchangeable: the cheapest is kept and the others
listed as its aliases; probes that flag no run are not candidates. Solved with HiGHS
(`scipy.optimize.milp`, relative gap 0); each stage reports whether it was proved
optimal (`--time-limit` per solver call).

**Rule.** The benign patterns W over the kept probes: whitelist (arbitrary) = every
observed pattern the optimum leaves silent, projected onto the kept probes, and the
empty one; subset (monotone) = the maximal ones of those; or = only the empty pattern
(an arbitrary or monotone optimum whose W is only the empty pattern is reported as
or). A pattern never observed alarms (whitelist), or alarms unless it lies below a
benign pattern (subset). The rule is checked to reproduce the optimum's decision on
every observed pattern.

**Cost model (version 1, an estimate).** Hot path per pass of the point: the probe's
instructions, the check (a branch, or `mrs` + lookup of the 16-bit benign mask: 6
instructions), saving flags the probe overwrites that are live after the point,
push/pop when it needs more registers than the point has free. Passes per call: a
point on a rare branch runs seldom, one before the branch on every call, so the sum of
passes over all symbolic paths is no call's count. `--cost average` (default): the
point's mean passes over the fault-free runs of the campaign (`golden_executions`; the
expected cost of a call for inputs drawn like the campaign's; the MILP's costs are
scaled by the number of runs, so it stays exact); `--cost worst`: the most passes of
any one path (`max_executions`: the worst call over every valid input). Dynamic cost
per call = passes x hot path; both are reported. Costs add up (two probes at a point
that could share a spill are counted twice). The or rule needs no decision code; any
other rule records the fired probes in a status word: each check branches to a cold
stub of its own that sets the probe's bit (the hot path is that of or), the word is
cleared at the entry and tested once before the return. Reported separately: the
fault-free cost of every call (12 instructions, in the objective), the status updates
when probes fire (8 per pass of a chosen probe, worst case: every pass), the
classification (6 + one test of 2-4 instructions per benign pattern + the branch to the
handler), and their worst-case sum. The instruction sequences are in `step2_cost.py`.
Inserting the code (and its exact cost, measured) is the next step.

**Validation.** The rule is chosen on the campaign's runs (in-sample: a rule that keeps
every TP there may miss a faulty run whose pattern was only seen silent). With
`--validate`, a second Stage 3 run of the same analysis with another `--campaign-seed`
is the test set. Checked: another file (SHA-256) and another campaign seed, and the
same probes, program, domain, entry and fault configuration (settings other than the
seed and the number of inputs, every campaign's fault values); refused otherwise.
Another seed does not keep every input out of the first campaign. One detector is
chosen on all training campaigns together, so a test input is not new if any training
campaign drew it, at any site and for any model: test runs whose input (the same
fingerprint: the same values) is among the inputs of all training campaigns are left
out, and counted per test campaign (in the training set, in its own campaign, runs left
out) and in all (`overlap`, `overlap_total`). Each class's rule and Stage 3's OR of
every probe are applied to the remaining runs. A training campaign left without runs
(not in the test file, or every input in the training set) is not validated
(`not_validated`, with the reason). Without `--validate`, 2-fold cross-validation by input
(`--cv-seed`; equal inputs in the same half): the whole choice made on half the
inputs, applied to the other half, both ways. "Optimization proved" is about the runs
the rule was chosen on; on the validation runs each class reports, per campaign, the
TP need computed from them (`ceil((1 - delta) x` the TP of every probe together there),
the TP lost and a status: `kept`, `lost`, `not validated` (no validation run) or `no TP
to keep` (every probe together detects none of its validation runs: nothing to check).
`validation_tp_preserved` is true only if every campaign keeps its TP, false if one
loses some, and null (unknown) otherwise: a campaign without validation runs is never
counted as kept.

## Output

The report gives, per campaign, P, N, TP^max and the TP needed; the selected class with
its probes (point, invariant, set, check, executions x hot path, aliases), its benign
patterns, the optimum of each stage, TP FN FP TN, TPR and FPR per campaign and the
validation; the other two classes; Stage 3's OR of every probe. `--json`:

| key | content |
|---|---|
| `source` | path, SHA-256 and settings of the Stage 3 JSON |
| `settings` | `rule`, `mode`, `delta`, `eps`, `cost` (average, worst), `time_limit_s`, `validation` |
| `campaigns` | `name`, `site`, `model`, `fault`, `P`, `N`, `tp_max` |
| `candidates` | `probes`, `columns` (distinct), `patterns` (observed, non-zero), `silent_probes`, `aliases`, `fault_free_runs` (the average's scale) |
| `selected` | the class of `--rule`, as in `classes` |
| `classes` | per class: `form` (or, whitelist, subset), `probes`, `points`, `probe_details`, `rule` (`benign_patterns`, `benign_words` (status-word values; bit b = b-th probe), `bit_of_probe`, `unseen_pattern`), `need_tp`, `performance` (TP FN FP TN, P, N, TPR, FPR per campaign), `mean_tpr`, `mean_fpr`, `overhead` (`cost_objective`, `probes_per_call` and `per_call_fault_free` {average, worst}, `decision` (`status_words`, `fault_free_per_call`, `status_update_worst`, `classification_worst`, `worst_per_call`, static size, `ram_bytes`), `static_instructions`, `static_bytes`), `optimality` (`proved`, per stage objective, value (exact), status; `decision_code`, lazy constraints, seconds), `optimization_proved`, `validation` (performance, `tp_need`, `tp_loss`, `tp_status` per campaign), `validation_tp_preserved`, `validation_tp_loss` |
| `baseline_all_probes_or` | Stage 3's detection: cost, performance, validation |
| `validation` | kind; test file, hash, campaign seed, runs used, `overlap` per test campaign (`inputs`, `also_in_training` (any training campaign), `also_in_same_campaign`, `runs_left_out`) and `overlap_total`; or the cross-validation seed and split; `not_validated` and `not_validated_why` |
| `optimization_proved` (= `proved`) | every solver stage proved optimal (on the training runs) |
| `validation_tp_preserved`, `validation_tp_loss` | of the selected class, on the validation runs: true, false or null (some campaign not checked); the loss of the campaigns checked |

Exit code 0, 1 when a stage hit its time limit (the result is the best found), 2 on an
error.

## Limitations

- In-sample optimum: validation tells how it carries over; the arbitrary rule (and any
  subset of the probes) can miss faults whose pattern was only seen in correct runs.
- Cost model version 1 (above): no sharing between probes, no measured cycles; the
  average is over the campaign's inputs (drawn from the domain as Stage 3 draws them).
- The status updates and the classification run only when a probe fires; they are
  reported, not optimised.
- The observation pattern is per run (a probe fired in any pass), as in Stage 3.
- More than 32 kept probes in a non-or rule need several status words; the decision
  cost is then a rough estimate.
