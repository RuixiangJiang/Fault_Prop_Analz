# Stage 2: safe conversion to flag-setting forms

Stage 1 gives, per fault, the arithmetic instructions the fault may reach (S1
candidates) and the flag-setting form (s-form) of each instruction: `add.w r1, r0, #1`
-> `adds.w r1, r0, #1`. Stage 2 converts every data-processing instruction whose
s-form does not change what the program does when no fault occurs, builds and
verifies the converted program, analyses the faults on it, and lists its monitor
points for Stages 3 and 4.

## 1. What Stage 2 does

| Step | Module | Does |
| --- | --- | --- |
| 1 | `step1_load` | reads one or more Stage-1 JSON files (one per fault) of the same listing, merges entry points and faults, and runs Stage 1 again for every fault with the merged entry points |
| 2 | `step2_golden` | runs Stage 1's dataflow without a fault (no fault-induced CFG edges) and checks the flag liveness of every instruction to decide |
| 3 | `step3_encode` | assembles every s-form with GNU as, lifts it, compares it with the original (size, flag writes, flag reads, registers and their values) |
| 4 | `step4_select` | decides per instruction and checks all selected conversions together |
| 5 | `step5_patch` | patches the program in place, lifts it again, verifies it against the original |
| 6 | `step6_monitor` | monitor points: flags each one shows per fault (Stage 1 rerun on the converted program), registers and flags free right after it, IT-block position |
| 7 | `step7_report` | report, JSON, patched objdump listing, patch list, patched `.bin` |

`validate.py` runs the original and the patched program in Unicorn and compares them.

### Every safe instruction is converted

Stage 2 decides every data-processing instruction of the protected region (the whole
listing without `--region`), whether a fault reaches it or not, and converts all safe
ones. Monitoring is a separate choice, left to Stage 4. The alternative, converting
only the instructions selected for monitoring, makes the program depend on the
selection, and a conversion changes how *other* faults behave:

```
ldr    r0, [r4]          @ fault F1
add.w  r1, r0, #1        @ A
cmp    r5, #0            @ fault F2: skip
bne    done
add.w  r2, r1, #1        @ B
done:
nop
```

Converting A is safe without a fault (cmp overwrites its flags), but if F2 skips the
cmp, bne reads A's flags. Whether A is converted therefore changes F2's effect, and
every candidate selection would need its own fault analysis. With every safe
instruction converted, the converted program is fixed: Stage 1 is run on it for every
fault (step 6), and selecting monitor points does not change it. The cost is the
conversion itself; in place, an s-form has the size of the original (section 5.2).
`--candidates-only` restores the narrower set (only the Stage-1 candidates of the
given faults).

### Decisions

| Decision | Meaning |
| --- | --- |
| `CONVERT` | flag-safe, encoded and checked; same size (or 2 bytes shorter, padded with a 16-bit `nop`): patched in place |
| `REASSEMBLE` | flag-safe and checked, but the s-form is longer (`add r8, r0` -> `adds.w r8, r8, r0`, `sub sp, #28`, any 16-bit instruction inside an IT block): later addresses would move, so it can only be converted in the assembly source |
| `ALREADY` | sets flags already (`adds`, `cmp`, `tst`, ...): a monitor point as it is |
| `UNSAFE` | a flag the s-form writes reaches a reader of the original program (a branch, an IT-predicated instruction, `adc`/`sbc`, `mrs`), or leaves the protected region with `--scope region`; the reasons name the reader |
| `UNSAFE_JOINT` | safe alone, but not together with the others (cannot happen by the argument below; kept as a check) |
| `UNAVAILABLE` | no flag-setting form (`mla`, `ubfx`, `uxtb`, DSP instructions, `addw #1665`, an `sp`/`pc` operand the s-form does not allow) |
| `UNDECIDED` | operands Stage 1 does not recognise |
| `ENCODING_MISMATCH` | the assembled s-form differs from what Stage 1 stated (a bug in the s-form rules) |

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

| Listing | Stage 1 | Decided | CONVERT | REASSEMBLE | ALREADY | UNAVAILABLE | S1 candidates | Unicorn check |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `-O0`, fault 0x2a | `--noalias` | 31 | 8 | 2 | 17 | 4 | 15 | PASS, 128 trials, 8/8 patched, 25/25 monitor points |
| `-O3`, fault 0xe | `--noalias` | 66 | 52 | 0 | 5 | 9 | 13 | PASS, 256 trials, 52/52, 57/57 |
| `-O3`, fault 0xe | conservative | 66 | 52 | 0 | 5 | 9 | 66 | PASS, 256 trials, 52/52, 57/57 |
| `-O3`, all 8 `ldrsh.w` | `--noalias`, 8 files | 66 | 52 | 0 | 5 | 9 | 61 | (same program as above) |

The converted program does not depend on the fault or the alias model; the S1
candidates do. No instruction of poly_tomsg is `UNSAFE`: every flag an s-form writes
is overwritten (`lsls`, `subs`, `cmp`) or dead at the return before a branch reads it.
The two `REASSEMBLE` ones are the `-O0` prologue (`sub sp, #28`, `add r7, sp, #0`).
In every run above, each fault affects the same instructions in the original and in
the converted program. pqm4 `fastntt` (fault at 0x1c, `--noalias`): of 317
data-processing instructions, 312 are `UNAVAILABLE` (`smlabt`, `smulwb`, `smulwt`,
`pkhtb`, `usub16`, `uadd16`: DSP instructions without a flag-setting form; they
include all 308 S1 candidates); only the loop arithmetic converts (3 `CONVERT`, 2
`ALREADY`).

## 2. Input

One or more Stage-1 JSON files of the same listing, one per fault:

```
python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O3.dis --fault 0xe --noalias --json s1_e.json
python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O3.dis --fault 0x2a --noalias --json s1_2a.json
python -m fault_prop.stage2 s1_e.json s1_2a.json --json s2.json --listing-out patched.dis
```

A Stage-1 JSON holds the whole program (address, bytes, text and function of every
instruction), so Stage 2 needs no listing. Merge rules:

- **Program**: every file must list the same instructions (address, bytes and
  function symbol; the symbols are entry points of the CFG).
- **Scope and region**: every file must have the same `--scope` and `--region`,
  or Stage 2 is given them (`--scope`, `--region`), which also overrides them.
- **Alias model**: the fault-free analysis uses `--noalias` only if every file
  used it (it can change which targets an indirect jump resolves to).
- **Entry points**: the union of the files' `--entry` addresses (Stage 1 records them
  in its JSON as `entries`; for a file from an earlier Stage 1, pass them with
  `--entry`). The analysis starts from the first instruction, every function symbol
  and these addresses.
- **Faults**: one per address, model, registers and alias model. Two files that
  differ only in their entry points describe the same fault.
- **Stage 1 again**: every fault is analysed again with the merged entry points and
  Stage 2's scope and region, so that all faults use the CFG of the rest of
  Stage 2. A file made without an `--entry` that another file used can miss
  candidates (a fault site reachable only from that entry); the report says where
  the rerun differs from a file.

| Option | Meaning |
| --- | --- |
| `--scope function\|region`, `--region FIRST:LAST` | override the files' flag-liveness boundary |
| `--entry ADDR` | extra entry point, as given to Stage 1 (repeatable) |
| `--candidates-only` | decide only the Stage-1 candidates of the given faults |
| `--json PATH` | full result for Stage 3 |
| `--listing-out PATH` | patched program as an objdump listing |
| `--patch-bin IN.bin --bin-base ADDR --bin-out OUT.bin` | patch a raw firmware image loaded at `ADDR` (default 0x08000000) |
| `--toolchain-dir DIR` | directory of `arm-none-eabi-as`, `-ld`, `-objdump` |

Stage 2 needs GNU binutils (it assembles the s-forms). Exit code: 0, or 1 if the
patched program fails the static verification, 2 on an input error.

## 3. Output

### Report

```
  entry points: 0x0
  decided     : 31 data-processing instructions (8 CONVERT, 2 REASSEMBLE, 17 ALREADY, 4 UNAVAILABLE)

  address     instruction         decision          s-form              size      S1  observed by (Stage 1)
  0x00000002  sub sp, #28         REASSEMBLE        subs.w sp, sp, #28  2->4      -   -
  0x00000040  mov r3, r2          CONVERT           movs r3, r2         2->2      yes 0x2a:data:noalias NG,ZR
...
Faults in the original and in the converted program (affected instructions, Stage 1)
  0x2a:data:noalias: 29 in the original, 29 in the converted program

Monitor points (patched program; flags that may differ per fault, Stage 1 rerun)
  address     instruction        origin    writes            free regs after        live flags  observed
  0x00000040  movs r3, r2        converted NG,ZR             r0,r1,r12              -           0x2a:data:noalias NG,ZR
  0x00000084  cmp r3, #7         already   NG,ZR,CY,OV       r3,r12                 NG,ZR,OV    -
```

- A fault is labelled `address:model[:regs][:noalias]`.
- `S1`: an S1 candidate of some fault. `observed by` (Stage 1 on the original) and
  `observed` (Stage 1 on the converted program): per fault, the flags the instruction
  writes that may differ between the golden and the faulty run. A flag the
  instruction keeps (C of `orrs.w r3, r3, lr`) may differ too, but then because of an
  earlier instruction, so it is not counted.
- `writes`: must-written flags, may-written ones in parentheses (C of `lsls.w` by a
  register is kept when the shift amount is zero; every flag under an IT condition).
- `free regs after`: registers dead right after the monitor point; `live flags`: flags
  live there. Code inserted after the monitor may overwrite the free registers and
  the flags that are not live (`mrs r12, APSR; tst r12, #0x40000000` needs r12 free
  and N, Z and C free: this `tst` also writes C).
- A monitor point inside an IT block shows `[IT slot k/n]`, and `insertion needs the IT
  rewritten` when it is not the last slot.
- "Faults in the original and in the converted program": the instructions each fault
  affects in both programs, with the differences.
- "Stage-1 conversion verdicts that differ from the fault-free check": a candidate
  Stage 1 called `UNSAFE` for a fault that is `SAFE` without one, with the reason
  (fault-induced control flow, such as a corrupted `bx r3` that may go anywhere, or
  another alias model).

### JSON (`--json`)

| Key | Content |
| --- | --- |
| `stage`, `sources`, `scope`, `region`, `noalias`, `entries` | run parameters (`stage` = 2) |
| `entry_points` | entry points of the analysis (first instruction, function symbols, `--entry`) |
| `candidates_only` | whether only Stage-1 candidates were decided |
| `faults` | per fault: label, address, text, model, seed registers, alias model, `sources` (files), `file_entries`, `original` and `patched` (`reachable`, `affected`; `original` also `S1_candidates`), `affected_only_original`, `affected_only_patched` |
| `summary` | number of instructions per decision |
| `decisions` | per instruction: address, text, Stage-1 s-form class, `s1_candidate`, `decision`, `s_form`, `old_bytes`, `new_bytes`, `fit` (`same`/`pad`/`longer`), `must_write`, `may_write`, `note`, `reasons`, `observed` (fault -> flags), `propagated` (faults), `stage1_verdicts` (fault -> Stage-1 verdict) |
| `patches` | in-place patches: address, old and new bytes (a padded one ends with `00bf`), old and new text |
| `reassemble` | `REASSEMBLE` conversions: address, text, s-form, old and new size |
| `monitors` | per monitor point: address, text in the patched program, original text, `origin` (`already`/`converted`), `must_write`, `may_write`, `observed` (rerun), `stage1_observed`, `free_regs_after`, `live_flags_after`, `free_flags_after`, `in_it_block`, `it_address`, `it_text`, `it_condition`, `it_slot` (1-based), `it_length`, `slot_condition`, `requires_it_rewrite` |
| `verification` | `joint` (conflicts dropped in step 4), `patched` (step-5 problems), `ok` |
| `stage1_differences`, `warnings`, `pads` | as in the report; addresses of inserted `nop`s |
| `instructions`, `patched_instructions` | the original and the patched program (address, bytes, text, function) |

### Patched program

`--listing-out` writes the patched program as GNU `objdump -d` output with its
function symbols. Stage 1 and the checkers read it like any other listing. Data words
of the original listing (literal pools) are not in it. `--patch-bin` writes the
in-place patches into a raw image (`arm-none-eabi-objcopy -O binary fw.elf fw.bin`)
after checking that *every* instruction of the analysed program is in the image with
its original bytes: the conversions are safe for that program only (with the `cmp`
before a `beq` replaced by a `nop`, an add's flags would reach the `beq`). Each patch
must replace one whole instruction with the same number of bytes, so no other
instruction is overwritten or moved.

## 4. Validation

```
python -m fault_prop.stage2.validate s2.json --trials 256
python -m fault_prop.stage2.validate s2.json --init r4=0x20000000,r5=0 --mem 0x20000000=5
python -m fault_prop.stage2.validate s2.json --entry 0x08000002 --nzcv C
```

Each state runs three times:

1. original program;
2. patched program: same instruction sequence (inserted `nop`s skipped), same
   registers after every instruction (all but NZCV), same stored bytes, same end
   (status, exit address, registers, memory); with `--scope region`, also the same
   flags wherever control leaves the region, except by a return to the caller (a jump
   to the value `lr` had at entry, `--init lr=...` or the checker's own; the flags are
   dead there, as in the static check);
3. patched program with the free registers and free flags overwritten by random
   values right after every monitor point (what inserted `mrs`/`tst` instructions
   would do): same instruction sequence, stored bytes, exit address, memory,
   registers live at the end (r0-r11 and sp after a return to the caller, all
   registers otherwise) and, with `--scope region`, flags at region exits.

States: trial t starts at entry point t mod E (every entry point of the analysis) with
NZCV value (t div E) mod 16, so 16 x E trials cover every pair; registers and memory
are random. A chosen state (`--init`, `--mem`) runs from every entry point with all 16
NZCV values; `--entry` and `--nzcv` (0-15, or the set flags such as `C`, `NZ`,
`none`) narrow that. External calls run the stub `adds r1, r1, r0 ; bx lr`, which
writes all four flags (the AAPCS rule the analysis assumes).

A Stage-2 result whose static verification failed (`verification.ok` is false) is
refused (exit code 2): its patched program is not the one Stage 2 vouches for.

A trial is *completed* when the original run leaves the program normally, *partial*
when it raises an exception or hits the step limit; a partial trial compares the
instructions up to there and checks that the patched runs stop the same way. The
summary gives both counts and the patched instructions and monitor points the
completed trials ran (and the ones only partial trials ran). Verdicts: `PASS` (no
difference, and the completed trials ran some patched instruction or monitor point),
`MISMATCH` (first difference printed), `INCONCLUSIVE` (no completed trial ran one),
`UNSUPPORTED`. The tests check that the checker finds a forced unsafe conversion
before a branch, one that only changes the exit address, flags left live at a region
exit, and a live register or flag listed as free.

## 5. Limitations

### 5.1 What "safe" covers

- **Fault-free runs only.** Safe means the converted program behaves like the
  original when no fault occurs. Under a fault the two can differ (F2 in section 1).
  Stage 2 runs Stage 1 on the converted program for every fault and reports the
  affected instructions of both programs; Stages 3 and 4 work on the converted
  program.
- **Same assumptions as Stage 1's conversion check.** External calls overwrite
  the flags and a return to the caller ends them (AAPCS); `--scope function`
  assumes the flags are dead where the listing ends, `--scope region` that they are
  live wherever control leaves the region other than by a return. Code that reads
  the flags after a call without writing them breaks the first assumption.
- **Incomplete CFG.** The fault-free CFG is Stage 1's: missing entry points,
  missing code or wrong function boundaries change it. An indirect jump with an
  unknown target goes to every instruction, which makes the check conservative.
- **REASSEMBLE is not verified on a binary.** These conversions are flag-safe on
  the CFG and their s-forms are checked (step 3), but the patched listing, the
  per-fault rerun and the Unicorn check contain only the in-place ones. An
  assembly-level conversion moves later code; the assembler resolves labels and
  literal pools, and rejects a `cbz`/`cbnz` (or a branch written with `.n`) whose
  target moves out of range.

### 5.2 Encoding and timing

- **In-place patching needs the same size.** A 16-bit instruction without a 16-bit
  s-form (high registers, `sp` forms, inside an IT block) becomes `REASSEMBLE`.
  The only shorter s-form, `muls` for `mul.w`, gets a `nop` after it, which is one
  more instruction to execute.
- **Timing.** The Cortex-M4 TRM gives data-processing instructions one cycle with
  or without S, and an in-place s-form keeps the size and alignment of the
  original, so instruction fetch does not change. The padding `nop` is an extra
  instruction. These are not measured here. *Stages 3/4 (HPC counters): confirm with
  the DWT cycle counter on the target.*
- **Fault sensitivity.** A converted instruction has a different encoding and may
  react to a glitch differently from the original (Stage 1 limitation 4.1).

### 5.3 Monitor points

- **Monitoring code is not inserted.** Stage 2 lists where the flags can be read,
  which registers and flags are free there, and the IT-block position; it does not
  insert `mrs`, stores or compare instructions. Inserting them moves later code
  (reassembly) and needs a free register: in `poly_tomsg -O3` (fault 0xe,
  conservative) 37 of the 57 monitor points have only `r4` free, 9 have `r4` and
  `lr`, and 7 have none.
- **Free registers and flags are conservative.** When Stage 1 cannot tell that
  `pop {pc}` returns to the caller (without `--noalias`, or after an external call,
  whose summary may overwrite the saved `lr` on the stack), every register counts as
  live at that exit. With `--scope function` the flags count as dead where the
  listing ends; with `--scope region` as live wherever control leaves the region.
- **IT blocks.** An IT covers at most 4 instructions. A monitor point that is not the
  last slot (`requires_it_rewrite`) needs its IT block split or rewritten before an
  instruction can follow it; after the last slot an inserted instruction runs
  unconditionally.
- **Observation is per fault and may-differ.** `observed` lists flags that *may*
  differ (Stage 1 over-approximation). Whether a difference separates faulty from
  benign runs is Stage 3's question.

### 5.4 Coverage

- **No s-form, no monitor.** `UNAVAILABLE` instructions (DSP code such as pqm4
  `fastntt`, `uxtb`, `ubfx`, `addw` with an immediate that is not a Thumb-2 modified
  immediate) observe nothing; such code needs another detector.
- **Validation is testing.** `PASS` means no difference was observed in the trials.
  The Unicorn check executes the ISA, not the Cortex-M4 pipeline, covers only the
  paths the states reach, and checks code after a crash only in other trials.
