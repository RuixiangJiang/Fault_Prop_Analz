# Fault_Prop_Analz

Static analysis of how a single injected fault propagates through Thumb-2
(Cortex-M) code, for detecting faults with the condition flags: arithmetic
instructions near the fault are converted to their flag-setting form (`add` ->
`adds`), and short flag-setting probes check invariants of the registers the fault
can reach.

Pipeline:

1. **Stage 1** (implemented): which instructions a faulted instruction may affect,
   and which arithmetic instructions could observe it through their flags.
2. **Stage 2** (implemented): which of them can be converted to the flag-setting
   form without changing any branch, the converted program, and its monitor points.
3. **Stage 3** (implemented): invariants of the registers at the fault site and in
   its slice, proved for every valid input (ranges, known bits, bit and register
   relations), the probes they give (short flag-setting checks: `cmp`, `tst`, ...,
   and the program's own flags) with the complete set of flag values each shows in
   fault-free runs, each checking only the bits and flags that can still reach the
   outputs, and which probes detect which faulty runs (the best TPR, every probe
   checked).
4. **Stage 4** (implemented: selection): which probes to insert and how their results
   decide (any of them, a monotone rule, or a whitelist of benign patterns), chosen
   together and exactly: every fault model keeps its TP (or all but a fraction), then
   the lowest FPR, then the lowest overhead; validated on runs it was not chosen on.

## Layout

```
src/fault_prop/            the package
    stage1/
        step1_listing.py   objdump output or plain assembly -> instructions
        step2_lift.py      P-code with pypcode (two SLEIGH bugs patched)
        step3_cfg.py       blocks, loops, post-dominators, indirect targets
        step4_domain.py    abstract state and transfer function
        step5_slice.py     fault seeding, fixpoint, control dependence
        step6_report.py    S1 sets, flag semantics, s-forms, conversion check, JSON
        cli.py             python -m fault_prop.stage1
        validate.py        python -m fault_prop.stage1.validate (concrete check, Unicorn)
    stage2/
        step1_load.py      Stage-1 JSON files -> program and merged candidates
        step2_golden.py    fault-free analysis, flag-liveness check per candidate
        step3_encode.py    s-forms assembled with GNU as and checked against the originals
        step4_select.py    decision per candidate, joint check (flag reaching definitions)
        step5_patch.py     in-place patch, re-lift, static verification
        step6_monitor.py   monitor points: observed flags per fault, free registers
        step7_report.py    report, JSON, patched listing, patch list, .bin patch
        cli.py             python -m fault_prop.stage2
        validate.py        python -m fault_prop.stage2.validate (original vs patched, Unicorn)
        README.md          what Stage 2 does, input, output, limitations
    stage3/
        step1_load.py      Stage-2 JSON and the input domain (objects, ranges, registers)
        step2_symexec.py   symbolic execution of the P-code over the domain (Z3)
        step3_invariants.py  candidate points; intervals, known bits, relations (Z3)
        step4_probes.py    template library, probes, benign flag sets, checks, cost data
        step5_concrete.py  Unicorn runs, fault injection, registers at the probe points
        step6_campaign.py  fault campaign per model: effects, detecting probes, TPR, FPR
        step7_report.py    report, JSON (detection matrix for Stage 4)
        outbits.py         output-sensitive bits: backward bit-level analysis from the outputs
        faults.py          fault models and values, runs and rates (no Unicorn)
        plan.py            the campaign's plan: inputs, executions, size (no Unicorn)
        cli.py             python -m fault_prop.stage3
        README.md          what Stage 3 does, soundness, input, output, limitations
    stage4/
        step1_load.py      Stage-3 JSON -> detection matrix (runs as observation patterns)
        step2_cost.py      cost model: hot path per probe, decision code per rule
        step3_select.py    joint MILP: probes and rule, lazy pair constraints, lexicographic
        step4_rule.py      the rule (or, whitelist, subset) and its decisions
        step5_validate.py  independent campaign or 2-fold cross-validation by input
        step6_report.py    report, JSON
        cli.py             python -m fault_prop.stage4
        README.md          what Stage 4 does, method, output, limitations
tests/
    runner.py              runs a test file without pytest
    stage1/
        snippets/          small annotated programs: input and expected result
        cases.py           snippet loader and the s-form table
        test_static.py     analysis tests (snippets + unit tests)
        test_concrete.py   checks against Unicorn
    stage2/
        snippets/          small annotated programs: Stage-1 runs and expected decisions
        cases.py           snippet loader
        test_static.py     snippets, reaching definitions vs Stage 1, encodings, poly_tomsg
        test_concrete.py   Unicorn differential checks, including wrong patches
    stage3/
        snippets/          small annotated programs: Stage-1 runs, domain, invariants
        cases.py           snippet loader
        test_stage3.py     invariants vs brute force, probes vs Unicorn, campaigns, examples
    stage4/
        test_stage4.py     the MILP vs brute force, rules, costs, validation, CLI, decompose
examples/
    poly_tomsg/            ML-KEM-512 poly_tomsg at -O0 and -O3, input domain, results
    decompose/             ML-DSA decompose at -O3, input domain, Stage 3 results
```

## Setup

```
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

Plain-assembly input is assembled with GNU binutils (`arm-none-eabi-as`, `-ld`,
`-objdump`); they are found on PATH, in the usual Homebrew / Arm GNU Toolchain /
xPack locations, through `$ARM_TOOLCHAIN_BIN`, or with `--toolchain-dir`. objdump
listings need no binutils for Stage 1; Stage 2 always needs them (it assembles the
flag-setting forms).

## Stage 1

```
python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O0.dis --fault 0x2a --noalias
python -m fault_prop.stage1 prog.s --fault 0x08000000 --model skip --json s1.json
arm-none-eabi-objdump -d fw.elf --disassemble=poly_tomsg | python -m fault_prop.stage1 - --fault 0x0800124c
```

- Fault models: `--model data` (the loaded value or the computed result is
  corrupted), `skip` (the instruction does not execute), `regs --regs r0,ZR`
  (named registers or flags corrupted after write-back; `pc` = control flow).
- `--noalias`: pointers in different entry registers point to separate objects.
- `--scope function|region`, `--region FIRST:LAST`: whether flags are live where
  control leaves the snippet or the protected region.
- `--cfg`, `--all`, `--pcode`: more detail in the report.

The report lists the affected instructions with the reason for each, S1 by
propagation (arithmetic instructions whose output may differ) and by observation
(arithmetic instructions whose flag-setting form would see the fault in its
flags), the flag-setting form of each candidate, and whether converting it is
safe for the branches that follow. `--json` writes everything for later stages.

The concrete checker runs the snippet in Unicorn with and without the fault and
checks that every instruction, register and memory byte that differs is in the
static result:

```
python -m fault_prop.stage1.validate prog.s --fault 0x08000000 --trials 300
python -m fault_prop.stage1.validate prog.s --fault 0x08000000 --init r0=5,r1=3 --flip 1
```

## Stage 2

```
python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O3.dis --fault 0xe --noalias --json s1.json
python -m fault_prop.stage2 s1.json --json s2.json --listing-out patched.dis
python -m fault_prop.stage2 s1_a.json s1_b.json s1_c.json --json s2.json    # several faults
python -m fault_prop.stage2.validate s2.json --trials 256
```

Input: one or more Stage-1 JSON files of the same listing, one per fault; Stage 1
is run again for every fault with the merged entry points. Every data-processing
instruction of the region gets a decision, so the converted program does not depend
on the faults: `CONVERT` (flag-safe, same size: patched in place), `REASSEMBLE`
(flag-safe, but the s-form is longer: convert in the assembly source), `ALREADY`
(sets flags already), `UNSAFE` (a new flag write reaches a reader; the reader is
named), `UNAVAILABLE`, ... The converted program is lifted again and verified, and
Stage 1 is run on it for every fault. The report lists the monitor points with the
flags each fault may change there, the registers and flags free right after each
one, and their IT-block position. `--listing-out` writes the converted program as an
objdump listing (Stage 1 reads it), `--patch-bin` patches a raw firmware image. The
checker runs the original and the converted program in Unicorn from every entry point
and NZCV value and compares them instruction by instruction. Details and
limitations: `src/fault_prop/stage2/README.md`.

## Stage 3

```
python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O3.dis --fault 0x32 --noalias --json s1.json
python -m fault_prop.stage2 s1.json --json s2.json
python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json --json s3.json
python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json \
    --fault-models skip,reg-writeback --json s3.json
python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json --no-campaign
```

Input: a Stage-2 result and the domain of the function (JSON: buffers, element
ranges, registers, memory regions, outputs, preserved state;
`examples/poly_tomsg/domain.json`). The fault can only show at its site and in its
forward slice (Stage 1, for every fault model of the campaign); there, the program
is executed symbolically (Z3) over the domain, every path and every pass, and the
solver proves invariants of every register the candidate instructions write:
signed and unsigned intervals (interval arithmetic, exact for linear code,
confirmed or searched by the solver), known bits, bit relations and relations to
other registers (proposed by sampled valid inputs, proved by the solver). A backward
bit-level analysis from the outputs gives, at every point, the bits of each register
and the flags that can still change the outcome; a register is checked only on the
field of those bits; by default Stage 3 builds both sets, the original probes and the
output-sensitive ones, and reports each set's rates (`--probe-mode`). Each invariant gives active probes from a template library
(`cmp`, `tst`, `eor`, `sub`), each assembled; where an instruction writes flags that
can reach the outputs, the program's own flags there are a passive probe. The benign flag set of every probe
is enumerated by the solver until no other value is satisfiable, so no fault-free
run with a valid input can trip it. The fault campaign injects one named fault model at
a time (instruction skip, register write-back, register, computation, memory data
or flag corruption; a model that does not apply to the instruction is refused),
records per run whether the fault was reached, injected and activated, its effect
on the function's outputs (output-corrupt, side-effect-corrupt, crash, hang,
exit-error, ineffective) and which probes show flags outside their set. Only the
output decides: a run whose output is right counts as fault-free, so detecting it
is a false alarm. Per model it reports the confusion matrix with TPR, FPR,
precision and accuracy, for all probes together and per probe; `--json` writes the
invariants, the probes with their cost data and this detection matrix for Stage 4.
Details and limitations: `src/fault_prop/stage3/README.md`; results on poly_tomsg
and decompose: `examples/`.

## Stage 4

```
python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json \
    --fault-models skip,reg-writeback --campaign-seed 12 --json s3_test.json
python -m fault_prop.stage4 s3.json --validate s3_test.json --json s4.json
python -m fault_prop.stage4 s3.json --rule monotone --mode relaxed
```

Input: a Stage-3 JSON with its campaign. Stage 4 chooses the probes to insert and the
rule that decides from them, together, by an exact MILP over the observed patterns
(which probes flagged a run): every fault model keeps its TP (`--mode strict`, the
default, or all but 0.1 %, 1 %, 5 %, `--delta`), then the lowest mean FPR (up to
`--eps` above it to save overhead), then the lowest dynamic cost per call (probes and
decision code; average over the campaign's fault-free runs, or `--cost worst`), then
the fewest probes. A probe that adds no TP is kept when it lowers the FPR (A AND B).
Rules: `or`, `monotone` (one more fired probe never turns an alarm off) and
`arbitrary` (default: a whitelist of benign patterns, anything else alarms); all three
are reported, each with its cost (estimated from Stage 3's cost data) and its
validation on an independent campaign (`--validate`: the same analysis with another
`--campaign-seed`; inputs both campaigns drew are left out) or by 2-fold
cross-validation over the inputs, with the TP lost there if any.
Details: `src/fault_prop/stage4/README.md`.

## Tests

```
.venv/bin/python -m pytest                       # all stages
.venv/bin/python tests/stage1/test_static.py     # without pytest
.venv/bin/python tests/stage1/test_concrete.py   # needs unicorn
.venv/bin/python tests/stage2/test_static.py     # needs binutils
.venv/bin/python tests/stage2/test_concrete.py   # needs binutils and unicorn
.venv/bin/python tests/stage3/test_stage3.py     # needs binutils and z3 (unicorn for the campaigns)
.venv/bin/python tests/stage4/test_stage4.py     # needs scipy (binutils, z3, unicorn for decompose)
```

A test case for stage 1 is a file in `tests/stage1/snippets/` whose header gives
the CLI arguments and the expected result (format in `tests/stage1/cases.py`); a
Stage-2 case gives the Stage-1 runs and the expected decisions
(`tests/stage2/cases.py`); a Stage-3 case gives the Stage-1 runs, the input domain
and the expected invariant of every candidate register (`tests/stage3/cases.py`).
A later stage goes into `src/fault_prop/stageN/` and `tests/stageN/`.
