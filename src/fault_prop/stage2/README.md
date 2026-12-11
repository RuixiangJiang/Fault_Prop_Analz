# Stage 2: safe conversion to flag-setting forms

Stage 1 lists, for one fault, the arithmetic instructions the fault may reach (S1
candidates) and the flag-setting form (s-form) of each: `add.w r1, r0, #1` ->
`adds.w r1, r0, #1`. Stage 2 decides which candidates can be converted without
changing what the program does when no fault occurs, builds the converted
program, verifies it, and lists the monitor points Stage 3 works with.

## 1. What Stage 2 does

| Step | Module | Does |
| --- | --- | --- |
| 1 | `step1_load` | reads one or more Stage-1 JSON files (one per fault) of the same listing, rebuilds the program, merges the candidates |
| 2 | `step2_golden` | runs Stage 1's dataflow without a fault (no fault-induced CFG edges) and checks the flag liveness of every candidate |
| 3 | `step3_encode` | assembles every s-form with GNU as, lifts it, compares it with the original (size, flag writes, flag reads, registers and their values) |
| 4 | `step4_select` | decides per candidate and checks all selected conversions together |
| 5 | `step5_patch` | patches the program in place, lifts it again, verifies it against the original |
| 6 | `step6_monitor` | monitor points: flags each one shows per fault (Stage 1 rerun on the patched program) and the registers free right after it |
| 7 | `step7_report` | report, JSON, patched objdump listing, patch list, patched `.bin` |

`validate.py` runs the original and the patched program in Unicorn and compares them.

### Decisions

| Decision | Meaning |
| --- | --- |
| `CONVERT` | flag-safe, encoded and checked; same size (or 2 bytes shorter, padded with a 16-bit `nop`): patched in place |
| `REASSEMBLE` | flag-safe and checked, but the s-form is longer (`add r8, r0` -> `adds.w r8, r8, r0`, any 16-bit instruction inside an IT block): later addresses would move, so it can only be converted in the assembly source |
| `ALREADY` | sets flags already (`adds`, `cmp`, `tst`, ...): a monitor point as it is |
| `UNSAFE` | a flag the s-form writes reaches a reader of the original program (a branch, an IT-predicated instruction, `adc`/`sbc`, `mrs`), or leaves the protected region with `--scope region`; the reasons name the reader |
| `UNSAFE_JOINT` | safe alone, but not together with the others (cannot happen by the argument below; kept as a check) |
| `UNAVAILABLE` | no flag-setting form (`mla`, `ubfx`, `uxtb`, DSP instructions, `addw #1665`, an `sp`/`pc` operand the s-form does not allow) |
| `UNDECIDED` | operands Stage 1 does not recognise |
| `ENCODING_MISMATCH` | the assembled s-form differs from what Stage 1 stated (a bug in the s-form rules) |
| `NOT_OBSERVING` | flag-safe, but no fault makes a flag it writes differ (only with `--observing-only`) |

### Why the safe conversions can all be applied together

Converting `c` is safe alone when no path from `c` reaches a reader of a flag `c`
newly writes before an instruction must-writes that flag. Let `C` be any set of
such instructions, and `r` a reader of flag `f` in the converted program. The
readers are original instructions (step 3 checks that an s-form reads no flag its
original does not read). On a fault-free execution, `r` sees the value written by
the last instruction before it that wrote `f`. If that instruction were some `c`
in `C`, the path from `c` to `r` would contain no must-writer of `f` (a
must-writer always writes), and the check of `c` alone would have found `r`.
So `r` sees the value of an original instruction, the same one as in the original
program, every branch decides the same way, and by induction along the execution
the two programs run the same instruction sequence. Joint safety therefore equals
individual safety.

Step 4 checks this with a reaching-definitions analysis of the four flags over the
program with every selected s-form in place, and step 5 repeats it on the patched
binary, lifted again from its bytes. A test runs the reaching-definitions check
against Stage 1's conversion check on every Stage-1 snippet (134 instructions with
an s-form, each with `--scope function` and `--scope region`): they agree on every
one, and the safe ones of a snippet together never conflict.

### Results on the paper example

`examples/poly_tomsg`, fault at the glitched `ldrsh.w`:

| Listing | Stage 1 | Candidates | CONVERT | ALREADY | UNAVAILABLE | Unicorn check |
| --- | --- | --- | --- | --- | --- | --- |
| `-O0`, fault 0x2a | `--noalias` | 15 | 4 | 8 | 3 | PASS, 100 trials, 4/4 patched instructions run |
| `-O3`, fault 0xe | `--noalias` | 13 | 10 | 1 | 2 | PASS, 200 trials, 10/10 |
| `-O3`, fault 0xe | conservative | 66 | 52 | 5 | 9 | PASS, 200 trials, 52/52 |
| `-O3`, all 8 `ldrsh.w` | `--noalias`, 8 files | 61 | 51 | 1 | 9 | PASS, 200 trials, 51/51 |

No candidate is `UNSAFE` here: every flag the s-forms write is overwritten (`lsls`,
`subs`, `cmp`) or dead at the function's return before any branch reads it. Every
conversion keeps its size. pqm4 `fastntt` (fault at 0x1c, `--noalias`): all 308
candidates are `UNAVAILABLE` (`smlabt`, `smulwb`, `smulwt`, `pkhtb`, `usub16`,
`uadd16`: DSP instructions without a flag-setting form).

## 2. Input

One or more Stage-1 JSON files of the same listing, one per fault:

```
python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O3.dis --fault 0xe --noalias --json s1_e.json
python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O3.dis --fault 0x2a --noalias --json s1_2a.json
python -m fault_prop.stage2 s1_e.json s1_2a.json --json s2.json --listing-out patched.dis
```

A Stage-1 JSON holds the whole program (address, bytes, text and function of every
instruction), so Stage 2 needs no listing. Merge rules:

- **Program**: every file must list the same instructions (address and bytes).
- **Scope and region**: every file must have the same `--scope` and `--region`,
  or Stage 2 is given them (`--scope`, `--region`), which also overrides them.
- **Alias model**: the fault-free analysis uses `--noalias` only if every file
  used it (it can change which targets an indirect jump resolves to).
- **Entry points**: Stage 1 now records its `--entry` addresses in the JSON
  (`entries`). For a file from the earlier Stage 1, pass them with `--entry`.
- **Candidates**: the union of every file's `S1_candidates` inside the region.
  Each candidate records which faults propagate to it and which flags each fault
  makes differ.

| Option | Meaning |
| --- | --- |
| `--scope function\|region`, `--region FIRST:LAST` | override the files' flag-liveness boundary |
| `--entry ADDR` | extra entry point, as given to Stage 1 (repeatable) |
| `--observing-only` | convert only candidates whose flags some fault makes differ |
| `--json PATH` | full result for Stage 3 |
| `--listing-out PATH` | patched program as an objdump listing |
| `--patch-bin IN.bin --bin-base ADDR --bin-out OUT.bin` | patch a raw firmware image loaded at `ADDR` (default 0x08000000) |
| `--toolchain-dir DIR` | directory of `arm-none-eabi-as`, `-ld`, `-objdump` |

Stage 2 needs GNU binutils (it assembles the s-forms). Exit code: 0, or 1 if the
patched program fails the static verification, 2 on an input error.

## 3. Output

### Report

```
  address     instruction         decision          s-form             size      observed by
  0x00000040  mov r3, r2          CONVERT           movs r3, r2        2->2      0x2a:data:noalias NG,ZR
  0x00000058  and.w r3, r3, #1    CONVERT           ands.w r3, r3, #1  4->4      0x2a:data:noalias NG,ZR
  0x0000006e  uxtb r2, r3         UNAVAILABLE       -                            -
...
Joint check (4 conversions together, flag reaching definitions): PASS
Patched program (4 in place): PASS (layout, unchanged instructions, s-forms, control flow, flag reaching definitions)

Monitor points (patched program; flags that may differ per fault, Stage 1 rerun)
  address     instruction        origin    writes       free after             observed
  0x00000040  movs r3, r2        converted NG,ZR        r0,r1,r12              0x2a:data:noalias NG,ZR
  0x0000006a  lsls.w r3, r2, r3  converted NG,ZR (CY)   r0,r2,r12              0x2a:data:noalias NG,ZR,CY
```

- A fault is labelled `address:model[:regs][:noalias]`.
- `observed by` (Stage 1) and `observed` (Stage 1 rerun on the patched program):
  per fault, the flags the instruction writes that may differ between the golden
  and the faulty run. A flag the instruction keeps (C of `orrs.w r3, r3, lr`) may
  differ too, but then because of an earlier instruction, so it is not counted.
- `writes`: must-written flags, may-written ones in parentheses (C of `lsls.w` by
  a register is kept when the shift amount is zero; every flag under an IT condition).
- `free after`: registers dead right after the monitor point, for an inserted
  `mrs Rd, APSR`.
- "Stage-1 conversion verdicts that differ from the fault-free check" lists a
  candidate Stage 1 called `UNSAFE` that is `SAFE` here, with the reason: a
  fault-induced CFG edge (a corrupted `bx r3` may go anywhere), another
  `--scope`/`--region`, or another alias model.

### JSON (`--json`)

| Key | Content |
| --- | --- |
| `stage`, `sources`, `scope`, `region`, `noalias`, `entries` | run parameters (`stage` = 2) |
| `faults` | label, address, text, model, seed registers, alias model, reachable, source file |
| `summary` | number of candidates per decision |
| `candidates` | per candidate: address, text, Stage-1 s-form class, `decision`, `s_form`, `old_bytes`, `new_bytes`, `fit` (`same`/`pad`/`longer`), `must_write`, `may_write`, `note`, `reasons`, `observed` (fault -> flags), `propagated` (faults), `stage1_verdicts` (fault -> Stage-1 verdict) |
| `patches` | in-place patches: address, old and new bytes (a padded one ends with `00bf`), old and new text |
| `reassemble` | `REASSEMBLE` conversions: address, text, s-form, old and new size |
| `monitors` | per monitor point: address, text in the patched program, original text, `origin` (`already`/`converted`), `must_write`, `may_write`, `observed` (rerun), `stage1_observed`, `free_regs_after`, `in_it_block` |
| `verification` | `joint` (conflicts dropped in step 4), `patched` (step-5 problems), `ok` |
| `stage1_differences`, `warnings`, `pads` | as in the report; addresses of inserted `nop`s |
| `instructions`, `patched_instructions` | the original and the patched program (address, bytes, text, function) |

### Patched program

`--listing-out` writes the patched program as GNU `objdump -d` output with its
function symbols. Stage 1 and the checkers read it like any other listing, so
Stage 3 can rerun Stage 1 on the converted program. Data words of the original
listing (literal pools) are not in it. `--patch-bin` writes the in-place patches
into a raw image after checking that the original bytes are at each address
(`arm-none-eabi-objcopy -O binary fw.elf fw.bin` gives such an image).

## 4. Validation

```
python -m fault_prop.stage2.validate s2.json --trials 200
python -m fault_prop.stage2.validate s2.json --init r0=0x20000000,r5=0 --mem 0x20000000=5
```

Each trial runs three times from the same random state:

1. original program;
2. patched program: same instruction sequence (inserted `nop`s skipped), same
   registers after every instruction (all but NZCV), same stored bytes, same end,
   registers and memory; with `--scope region`, also the same flags wherever
   control leaves the region;
3. patched program with the free registers overwritten by random values right
   after every monitor point (what an inserted `mrs` would do): same instruction
   sequence, stored bytes, memory, and registers live at the end (r0-r11 and sp
   after a return to the caller, all registers otherwise).

External calls run the stub `adds r1, r1, r0 ; bx lr`, which writes all four flags
(the AAPCS rule the analysis assumes). Verdicts: `PASS` (no difference, and some
trial ran a patched instruction or a monitor point), `MISMATCH` (first difference
printed), `INCONCLUSIVE`, `UNSUPPORTED`. The tests check that the checker finds a
forced unsafe conversion before a branch, flags left live at a region exit, and a
live register listed as free.

## 5. Limitations

### 5.1 What "safe" covers

- **Fault-free runs only.** Safe means the converted program behaves like the
  original when no fault occurs. Under a fault the two can differ: if the fault
  skips the `cmp` that overwrites a converted instruction's flags, the following
  branch reads the converted instruction's flags in the converted program and an
  older value in the original. *Stage 3: analyse the converted program (rerun
  Stage 1 on `--listing-out`, as step 6 does); do not reuse Stage-1 results of the
  original program.*
- **Same assumptions as Stage 1's conversion check.** External calls overwrite
  the flags and a return to the caller ends them (AAPCS); `--scope function`
  assumes the flags are dead where the listing ends, `--scope region` that they are
  live wherever control leaves the region. Code that reads the flags after a call
  without writing them breaks the first assumption.
- **Incomplete CFG.** The fault-free CFG is Stage 1's: missing entry points,
  missing code or wrong function boundaries change it. An indirect jump with an
  unknown target goes to every instruction, which makes the check conservative.
- **REASSEMBLE is not verified on a binary.** These conversions are flag-safe on
  the CFG and their s-forms are checked (step 3), but the patched listing and the
  Unicorn check contain only the in-place ones. An assembly-level conversion moves
  later code; the assembler resolves labels and literal pools, and rejects a
  `cbz`/`cbnz` (or a branch written with `.n`) whose target moves out of range.

### 5.2 Encoding and timing

- **In-place patching needs the same size.** A 16-bit instruction without a 16-bit
  s-form (high registers, `sp` forms, inside an IT block) becomes `REASSEMBLE`.
  The only shorter s-form, `muls` for `mul.w`, gets a `nop` after it, which is one
  more instruction to execute.
- **Timing.** The Cortex-M4 TRM gives data-processing instructions one cycle with
  or without S, and an in-place s-form keeps the size and alignment of the
  original, so instruction fetch does not change. The padding `nop` is an extra
  instruction. These are not measured here. *Stage 3/4 (HPC counters): confirm with
  the DWT cycle counter on the target.*
- **Fault sensitivity.** A converted instruction has a different encoding and may
  react to a glitch differently from the original (Stage 1 limitation 4.1).

### 5.3 Monitor points

- **Monitoring code is not inserted.** Stage 2 lists where the flags can be read and
  which registers are free there; it does not insert `mrs`, stores or compare
  instructions. Inserting them moves later code (reassembly) and needs a free
  register: in `poly_tomsg -O3` (fault 0xe, conservative) 37 of the 57 monitor
  points have only `r4` free, 9 have `r4` and `lr`, and 7 have none.
- **Free registers are conservative.** When Stage 1 cannot tell that `pop {pc}`
  returns to the caller (without `--noalias`, or after an external call, whose
  summary may overwrite the saved `lr` on the stack), every register counts as live
  at that exit, so fewer registers are free.
- **IT blocks.** A monitor point inside an IT block (`in_it_block`) needs the
  inserted instruction to join its IT block.
- **Observation is per fault and may-differ.** `observed` lists flags that *may*
  differ (Stage 1 over-approximation). Whether a difference separates faulty from
  benign runs is Stage 3's question.

### 5.4 Coverage

- **No s-form, no monitor.** `UNAVAILABLE` instructions (DSP code such as pqm4
  `fastntt`, `uxtb`, `ubfx`, `addw` with an immediate that is not a Thumb-2 modified
  immediate) observe nothing; such code needs another detector.
- **Validation is testing.** `PASS` means no difference was observed in the trials;
  the Unicorn check executes the ISA, not the Cortex-M4 pipeline, and covers only
  the paths the random states reach.
