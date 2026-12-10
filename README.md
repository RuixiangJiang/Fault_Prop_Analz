# Fault_Prop_Analz

Static analysis of how a single injected fault propagates through Thumb-2
(Cortex-M) code, for detecting faults with the condition flags: arithmetic
instructions near the fault are converted to their flag-setting form (`add` ->
`adds`) and the flags are monitored.

Pipeline:

1. **Stage 1** (implemented): which instructions a faulted instruction may affect,
   and which arithmetic instructions could observe it through their flags.
2. Stage 2: which of them can be converted to the flag-setting form without
   changing any branch.
3. Stage 3: detection capability of the converted instructions.
4. Stage 4: the smallest set of instructions that best separates faulty runs from
   benign ones.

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
tests/
    runner.py              runs a test file without pytest
    stage1/
        snippets/          small annotated programs: input and expected result
        cases.py           snippet loader and the s-form table
        test_static.py     analysis tests (snippets + unit tests)
        test_concrete.py   checks against Unicorn
examples/
    poly_tomsg/            ML-KEM-512 poly_tomsg at -O0 and -O3, with results
```

## Setup

```
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

Plain-assembly input is assembled with GNU binutils (`arm-none-eabi-as`, `-ld`,
`-objdump`); they are found on PATH, in the usual Homebrew / Arm GNU Toolchain /
xPack locations, through `$ARM_TOOLCHAIN_BIN`, or with `--toolchain-dir`. objdump
listings need no binutils.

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

## Tests

```
.venv/bin/python -m pytest                       # all stages
.venv/bin/python tests/stage1/test_static.py     # without pytest
.venv/bin/python tests/stage1/test_concrete.py   # needs unicorn
```

A test case for stage 1 is a file in `tests/stage1/snippets/` whose header gives
the CLI arguments and the expected result (format in `tests/stage1/cases.py`).
A later stage goes into `src/fault_prop/stageN/` and `tests/stageN/`.
