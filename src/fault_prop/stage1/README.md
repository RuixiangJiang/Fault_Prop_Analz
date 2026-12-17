# Stage 1 — fault propagation analysis

Stage 1 takes a piece of Thumb-2 code, one faulted instruction and a fault model.
It reports which instructions the fault may affect, and which arithmetic
instructions could observe the fault through the condition flags if converted to
their flag-setting form (`add` -> `adds`). Its JSON output is the input of Stage 2.

```
python -m fault_prop.stage1 LISTING (--fault ADDR | --fault-index N) [options]
```

---

## 1. What Stage 1 does

### 1.1 Questions answered

For one fault site and one fault model, Stage 1 computes:

| result | meaning |
|---|---|
| **affected instructions** | instructions whose execution may differ between the golden run and the faulty run: a register, flag or stored byte they write, the branch decision they make, or the number of times they run |
| **S1 by propagation** | affected instructions that are arithmetic / data-processing (the fault site first, if it is one and can run): their original output may differ |
| **S1 by observation** | arithmetic instructions whose flags may differ once they are in flag-setting form. This set can contain an instruction that is not affected: in `mov.w r2, #0; and.w r1, r2, r0, lsl #1` the result is always 0, but `ANDS.W` sets C from bit 31 of the faulted `r0` |
| **flag semantics** | for every instruction, which of N, Z, C, V it really reads, always writes, may write, or leaves unchanged |
| **s-form** | for every S1 candidate: whether a flag-setting form with the same operands exists in ARMv7-M, its exact text and size, and the flags it writes (`addw r1, r0, #128` -> `adds.w`, `addw r2, r0, #1665` has none, `mov r1, r0` -> `movs` writes N and Z only) |
| **conversion check** | for every candidate with an s-form: would the flags it writes reach an instruction that reads those flags in the original program (`SAFE` / `UNSAFE`, with the reader and the path) |

S1 candidates = S1 by propagation ∪ S1 by observation. They are the instructions
Stage 2 decides on.

### 1.2 Fault models

| `--model` | the fault | at the fault site |
|---|---|---|
| `data` (default) | the loaded value or the computed result is corrupted: every destination of the instruction (registers, flags, stored bytes, `lr` of a `bl`, the results of an external call, the target of `bx`/`pop {pc}`) | if converted, its flags differ too (fault in the computation) |
| `skip` | the instruction does not execute: its destinations keep their old values; a skipped branch or call falls through | flags stale |
| `regs --regs r0,ZR` | the named registers or flags are corrupted after write-back; `pc` = control flow continues anywhere | flags correct unless a flag is named |

### 1.3 How (one module per step, in `src/fault_prop/stage1/`)

| step | module | work |
|---|---|---|
| 1 | `step1_listing.py` | listing -> instructions (bytes from objdump, or assembled with GNU binutils) |
| 2 | `step2_lift.py` | instructions -> P-code with pypcode (Ghidra SLEIGH, `ARM:LE:32:Cortex`); two SLEIGH bugs patched (missing C write of ANDS/MVNS/MOVS with a shifted or rotated operand, Ghidra #6568; 32-bit `MOV(S).W Rd, Rm, LSR #32` decoded as a shift by 0) |
| 3 | `step3_cfg.py` | control-flow graph: blocks, loops, post-dominators, calls into the snippet, indirect targets |
| 4 | `step4_domain.py` | abstract state and transfer function: byte-granular taint of registers and temporaries, tainted memory locations, golden address values (origin + offset) for alias decisions |
| 5 | `step5_slice.py` | fault seeding, worklist fixpoint, control dependence (instructions between a tainted branch and its post-dominator), resolution of indirect jumps |
| 6 | `step6_report.py` | S1 sets, flag semantics, s-forms, conversion check, report, JSON |

The concrete checker `python -m fault_prop.stage1.validate` runs the code in Unicorn
with and without the fault and checks that every instruction, register and memory
byte that differs is in the static result (needs `pip install -e ".[validate]"`).

---

## 2. Input

### 2.1 Listing

Two formats, detected automatically. `-` reads the listing from stdin.

**(a) objdump output** (`arm-none-eabi-objdump -d` or `llvm-objdump -d`). The encoded
bytes are taken from the listing, so the analysed instructions are exactly those in
the firmware. No binutils needed.

```
08000480 <start>:
 8000480:	6820      	ldr	r0, [r4, #0]
 8000482:	f100 0101 	add.w	r1, r0, #1
```

**(b) plain assembly**, one instruction per line; labels, `@` comments and an
optional address prefix are allowed. Numeric branch targets inside the snippet
become labels, others become external symbols.

```
0x08000480: LDR   R0, [R4]
0x08000482: ADD.W R1, R0, #1
```
```
    ldr   r0, [r4]
    cmp   r0, #0
    beq.n done
    mov.w r1, #1
done:
    nop
```

Plain assembly is assembled for Cortex-M4 (`.syntax unified`, `-mcpu=cortex-m4`) with
`arm-none-eabi-as/-ld/-objdump`, starting at the first written address, or at
`--base`, or at `0x08000000`. If an instruction assembles to a different width than
the written addresses imply, a warning is printed and the assembled addresses are
used (write `.w`/`.n`, or use objdump input). Binutils are found on PATH, in the
usual Homebrew / Arm GNU Toolchain / xPack locations, through `$ARM_TOOLCHAIN_BIN`,
or with `--toolchain-dir`.

Entry points: the first instruction, every objdump function symbol that no branch
in the snippet targets, and every `--entry ADDR`. Labels of plain assembly are not
entry points. Code not reachable from an entry is not analysed (code reachable only
through a fault-induced jump is). For a later stage that analyses one function,
`CFG.build(..., entry_addrs, exclusive_entries=True)` (and `run_slice(...,
exclusive_entries=True)`) makes the given addresses the only entries; Stage 3 uses
it with its `--entry`. The command line keeps the default.

### 2.2 Options

| option | meaning |
|---|---|
| `--fault ADDR` / `--fault-index N` | the faulted instruction, by address (hex) or by 0-based position |
| `--model data\|skip\|regs`, `--regs LIST` | fault model (1.2); `--regs` takes registers and flags (`r0`, `sp`, `pc`, `ZR`, `flags`) |
| `--noalias` | pointers in different entry registers (`r0@in`, `r1@in`, ...) point to separate objects; loaded pointers, call results and absolute addresses still may alias anything |
| `--scope function\|region` | conversion check: `function` (default) = the listing is a whole function, flags are dead where it ends; `region` = the code is cut out of a larger function, flags may be live wherever control leaves it. A return to the caller always kills the flags (AAPCS) |
| `--region FIRST:LAST` | protected region inside the listing (first and last instruction address, hex); only its instructions are conversion candidates |
| `--entry ADDR` | extra entry point (repeatable) |
| `--json PATH` | write the full result (2.3) |
| `--cfg`, `--all`, `--pcode` | print the control-flow graph, every instruction, the P-code |
| `--base`, `--prefix`, `--toolchain-dir` | plain assembly: start address, binutils prefix, binutils directory |

---

## 3. Output

### 3.1 Report (stdout)

```
$ python -m fault_prop.stage1 snippet.s --fault 0x08000000
...
Affected instructions: 1 affected of 7
   idx  address     instruction       why
 >   0  0x08000000  ldr r0, [r4, #0]  FAULT SITE
     2  0x08000004  add.w r1, r0, #1  data: r0

S1 - arithmetic instructions: 1 by propagation (original output may differ), 1 by observation (flags of the s-form may differ)
   idx  address     instruction       op     flags now    s-form                 IT-cond  prop  obs          convert
     2  0x08000004  add.w r1, r0, #1  add    -            potentially_available  no       yes   NG,ZR,CY,OV  adds.w: UNSAFE

Conversion check (flags the s-form writes vs. flag liveness in the original program)
  0x08000004  add.w r1, r0, #1 -> adds.w: UNSAFE   (adds.w r1, r0, #1)
      newly written flags: NG, ZR, CY, OV
      CY is read by bcs.n 8000012 <target> (0x800000c); lsls.w r2, r6, r7 (0x8000008) may leave CY unchanged when the shift amount is zero [must-write NG,ZR, may-write CY, preserved OV]

Tainted at snippet exit: r0 r1
```

- `why`: `data: r0, mem[r4@in+0x8:4]` (tainted inputs that reach a tainted output),
  `control: 0x...` (control-dependent on a tainted branch at that address),
  `branch decision` (the instruction's own branch decision may differ), `call inputs`
  (a call whose arguments, target or condition are tainted).
- Flags are named as in SLEIGH: `NG` = N, `ZR` = Z, `CY` = C, `OV` = V.
- s-form classes: `already` (sets flags now), `potentially_available`, `unavailable`
  (with the reason), `operand_dependent` (operands not recognised).
- `*` marks an instruction whose P-code was patched (step 2); `note:` lines
  report assumptions taken (loops, unresolved indirect jumps, unreachable fault site).

### 3.2 JSON (`--json`)

Instruction indices (`idx`) are positions in the listing and stay the same across
stages.

| key | content |
|---|---|
| `stage`, `fault` | `1`; fault site (`idx`, `addr`, `text`, `model`, `seed_regs`, `corrupts`) |
| `noalias`, `scope`, `region` | analysis settings |
| `fault_reachable` | `false` if the fault site cannot run; then every set below is empty |
| `affected` | indices of affected instructions |
| `output` | fault site + affected |
| `S1` = `S1_candidates` | S1 by propagation ∪ by observation, fault site first |
| `S1_propagation`, `S1_observation` | the two sets |
| `S1_region_candidates` | candidates inside `--region` (all candidates without it) |
| `exit_taint` | registers and memory locations that may differ when the snippet ends |
| `warnings` | the `note:` lines |
| `instructions` | one record per instruction (below) |

Per instruction:

| key | content |
|---|---|
| `idx`, `addr`, `addr_hex`, `user_addr`, `bytes`, `text`, `func` | identity (`user_addr` = address written in plain assembly) |
| `fault_site`, `affected` | booleans |
| `why` | `data_inputs`, `control_from` (branch addresses), `decision_tainted`, `call_tainted` |
| `arith` | mnemonic class (`arith`, `op`, `group`, `s_suffix`, `cond`, `width`) |
| `s_form` | `class`, `name`, `text`, `size`, `must`, `may`, `note` |
| `flags_written_now` | flags the instruction writes as it is |
| `flags_effective_read`, `flags_must_write`, `flags_may_write`, `flags_preserved` | flag semantics |
| `s1_propagation` | boolean |
| `s1_observation` | `null`, or `{"flags": [...], "exact": bool}` (`exact` is false without GNU as) |
| `conversion` | `null`, or `verdict` (`SAFE`, `UNSAFE`, `UNAVAILABLE`, `UNDECIDED`), `s_form`, `s_form_text`, `s_form_size`, `must_write`, `may_write`, `writes`, `note`, `reasons` (`flag`, `kind`, `reader`, `may_preserve`, `text`) |
| `reg_reads`, `reg_writes`, `kind`, `conditional`, `block`, `in_loop`, `pcode` | details from steps 2-3 |
| `sleigh_cy_suspect`, `sleigh_lsr32_fixed` | P-code patched |

### 3.3 Examples and tests

- `examples/poly_tomsg/`: ML-KEM-512 `poly_tomsg` at `-O0` and `-O3`, with commands
  and results.
- `tests/stage1/snippets/`: small programs with their expected results; each file's
  header shows the command line for it.

---

## 4. Limitations

Stage 1 code does not need to change for these, but later stages have to account
for them. Each item says where it matters.

### 4.1 Fault model

- **Logical faults only.** Data corruption, skips and register corruption are
  modelled; the physical mechanisms behind them (clock or voltage glitch, EM) are
  not. *Stages 3-4: a detection result holds for the logical fault model, and has
  to be confirmed on the ChipWhisperer target.*
- **Single fault, any iteration.** In a loop, the fault is seeded every time the
  fixpoint visits the faulted instruction, so the result covers a fault in any
  iteration, and may contain effects that only a fault in several iterations would
  cause. *Stage 3: do not read the affected set as the effect of one particular
  dynamic fault.*
- **Static fault location.** A fault is given as an instruction address; dynamic
  instance, pipeline stage and clock cycle are not modelled. *Stage 4: a fault
  campaign maps glitch offsets to instructions; that mapping is outside Stage 1.*
- **Converted code is new code.** An s-form can have a different encoding, size
  (`s_form_size`: some 16-bit instructions need a 32-bit s-form, which shifts every
  later address) and timing, so it may react differently to a glitch. *Stages 2-4:
  re-check the fault sensitivity of the converted binary; do not assume it equals
  that of the original.*

### 4.2 Propagation analysis

- **Over-approximation.** "Affected" means *may* be affected. False positives are
  expected. Soundness is checked concretely (4.5), not proved.
- **Byte granularity.** Register and memory taint is per byte, flags per flag. A
  dependency on one bit is a dependency on its whole byte (`and r0, #1` keeps the
  low byte tainted; C from `lsl #1` depends on byte 3).
- **Limited masking.** Constants that decide an operation (`x & 0`, `x | ~0`,
  `x * 0`, shifts by the width) and `op(x, x)` identities inside one instruction
  (`eor r1, r0, r0`) are recognised. Identities across instructions
  (`mov r1, r0; eor r2, r0, r1`), value ranges and correlated operands are not.
- **Path-insensitive joins.** States from different paths are merged at join points;
  correlated or infeasible branch conditions can add spurious dependencies.
- **Loops.** Values carried around a loop are merged with the values from before
  the loop, losing per-iteration values.
- **Alias analysis by origin and offset.** An address is an origin (entry register,
  loaded value, call result, absolute) plus an offset. Only an origin plus or minus
  an integer keeps its object; masked, negated, multiplied or summed pointers may
  alias anything. A store through a tainted address, or a call with tainted inputs,
  counts as possibly writing any location. Without `--noalias`
  the stores through an argument may overwrite the saved return address, so a final
  `pop {pc}` may jump anywhere (`poly_tomsg -O3`: 86 of 87 instructions affected,
  21 with `--noalias`).
- **`--noalias` is an assumption.** It is correct only if the entry pointers really
  point to separate objects; if not, it can miss affected instructions.

### 4.3 Architecture and control flow

- **Instruction coverage.** Thumb-2 for Cortex-M4. Semantics come from pypcode /
  SLEIGH; flag semantics were checked against Unicorn for 35 encodings and for every
  proposed s-form, not for the whole instruction set. Floating-point and
  special-register instructions (`vadd.f32`, `mrs`, `msr`) are used as SLEIGH lifts
  them, without such a check. SLEIGH user-defined operations (P-code `CALLOTHER`)
  are handled conservatively: every input flows to every output.
- **SLEIGH bugs.** Two were found and patched; others may exist.
- **Indirect control flow.** An unresolved or corrupted target (`bx r3` with a
  loaded or faulted `r3`, `--regs pc`) may go to any instruction of the listing or
  leave it, which makes most of the listing affected.
- **Calls.** External calls use an AAPCS summary (inputs r0-r3, s0-s15, sp, memory;
  r0-r3, r12, flags, Q, GE, s0-s15 overwritten; a tainted input taints every result
  and all memory). Calls into the listing are followed, but a callee with several
  call sites is analysed once for all of them.
- **No system-level effects.** Interrupts, exceptions, DMA, peripherals,
  concurrency and self-modifying code are not modelled.
- **Input completeness.** Missing instructions, wrong function boundaries or
  missing entry points change the control flow and the flag-liveness result. Plain
  assembly can assemble to other widths than the original binary; objdump input
  avoids that.

### 4.4 Flag observation and conversion

- **Observable is not detectable.** S1 by observation says a flag *may* differ. It
  does not say the difference separates faulty runs from benign runs for unknown
  inputs. *Stage 3 decides detection capability.*
- **One conversion at a time.** Each candidate's s-form and its conversion check
  are evaluated alone on the original program. Converting several instructions
  changes the flags that later candidates and branches see. *Stages 2 and 4 must
  re-check combinations.*
- **Conditional flag writes.** Under an IT condition, with a shift amount of zero,
  or through a conditional call, a flag is only *may*-written; the analysis cannot
  say which executions write it.
- **NZCV only, s-forms only.** Q and GE are not used for observation. Instructions
  without a flag-setting form (DSP such as `smulbb` / `sadd16`, `uxtb`, `mla`,
  `addw` with an immediate that is not a Thumb-2 modified immediate) cannot observe
  anything (pqm4 `fastntt`: 308 instructions by propagation, 0 by observation).
  *Stage 2/4: such code needs other monitoring.*
- **GNU as for exact observation.** S1 by observation assembles the s-forms; without
  binutils it falls back to "every s-form flag of an instruction with a tainted
  input" and marks the records `exact: false`.
- **Boundary assumption.** The conversion check depends on `--scope`: with
  `function`, flags are assumed dead when the listing ends; with `region`, assumed
  live wherever control leaves the region.
- **Only the s-form itself is checked.** Instructions added to read, store or compare
  the flags (`mrs`, stores, branches to a handler) are not part of the conversion
  check and can themselves change flags, registers or memory. *Stage 2.*
- **S1 by observation has no concrete check yet.** It uses the same transfer
  function as propagation, applied to s-forms whose semantics were checked against
  GNU as, P-code and Unicorn; the checker does not yet run converted code.

### 4.5 Validation

- **Finite testing.** The Unicorn checker runs a finite set of random and chosen
  states. `PASS` means no counterexample was observed, not that the result is sound.
- **Emulation.** Unicorn executes the ISA, not the Cortex-M4 microarchitecture, so
  it says nothing about physical fault sensitivity.
- **Injection coverage.** The checker can corrupt r0-r12, sp, lr and NZCV. Q, GE,
  s-registers and pc are reported as `UNSUPPORTED`.
- **Unmappable memory locations.** A static location built from a loaded pointer,
  an unknown offset or `TOP` cannot be mapped to a concrete address and counts as
  covering every byte, which weakens the exit-memory check.
- **Abnormal runs.** When a run raises an exception or hits the step limit, only
  the executions both runs completed are compared (`partial-trace trials`).
