# Stage 3: benign flag sets and detection

Stage 2 gives the converted program and its monitor points: instructions that set
the flags and that a run-time check could read them after. Stage 3 answers, for
every monitor point m, which NZCV values m can show in a fault-free run with a valid
input: its **benign set** B_m. A run is flagged when some execution of m shows a
value outside B_m. Stage 3 then runs a fault campaign, one named fault model at a
time, and records per faulty run which monitor points detect it. That detection
matrix, with the best TPR (every monitor point checked), is the input of Stage 4,
which looks for the cheapest set of monitor points that keeps it.

## 1. What Stage 3 does

| Step | Module | Does |
| --- | --- | --- |
| 1 | `step1_load` | reads the Stage-2 JSON (refused if its verification failed) and the input domain, checking every field |
| 2 | `step2_symexec` | executes the P-code of the converted program symbolically (Z3 bit-vectors) from the entry, over the domain, and records the NZCV term of every monitor execution with its path condition |
| 3 | `step3_benign` | per execution: asks the solver for an NZCV value not yet in B_m, adds it, repeats until unsat; then marks each value confirmed or not |
| 4 | `step4_concrete` | Unicorn: replays every confirmed value's witness, and sweeps valid inputs (every element value at every position, then random inputs) checking that nothing outside B_m appears |
| 5 | `step5_campaign` | fault campaign per fault model: golden run, faulty runs; reached, injected, activated; effect class; detecting monitor points; TPRs |
| 6 | `step6_report` | report and JSON |

### Benign sets: complete, and exact where it can be shown

Each monitor point gets two attributes:

- **complete**: every NZCV value m can show in a fault-free run with a valid input
  is in B_m. Detection uses this set: with it, no fault-free run is ever flagged.
- **exact**: complete, and every value in B_m has a valid input that produces it
  (no unreachable value in the set).

Completeness rests on three things.

1. **Every path, every execution.** The symbolic execution starts from a state
   that stands for every valid input at once (symbolic elements, symbolic object
   placement, symbolic registers and flags). At a branch whose condition depends on
   the input both sides are explored, and loops are unrolled as the program runs
   them, so every execution of every monitor point on every feasible path is
   recorded with its own NZCV term. The feasibility of each side of a branch must be
   sat or unsat: a solver `unknown` stops Stage 3 (dropping the side could lose
   values, keeping it could add impossible ones). So does a path longer than
   `max_steps`, more than `max_paths` paths, and control going anywhere but an
   instruction of the listing or the caller (a branch outside the listing, a fall
   through its end, a jump into the middle of an instruction).
2. **Exact terms.** Registers, flags and the bytes of the domain's objects are exact
   Z3 terms over the inputs; addresses are resolved to (object, offset), so a load
   reads exactly what was stored. Where the program does something the domain does
   not describe, Stage 3 either stops (a store outside every object, an indirect
   jump to an unknown target, an external call that gets a pointer into the
   caller's frame) or uses an **unknown value**: the result of a call to code
   outside the listing (r0-r3, r12, the flags, every object, the stack below sp),
   a load outside every object. An unknown value can take any value, so the set
   stays complete.
3. **Enumeration until unsat.** For each execution e of m, the solver gets
   `domain ∧ path(e) ∧ nzcv(e) ∉ B_m` until it answers unsat (`unknown` stops
   Stage 3). At that point no valid input on that path gives a new value. B_m is
   per monitor point, the union over its executions.

Exactness is decided per value. A value is **confirmed** when some valid input
makes m show it *whatever the unknown values are*: either neither the NZCV term nor
the path condition of that execution contains an unknown value, or the solver finds
an input with `domain ∧ ∀u: (path(e) ∧ nzcv(e) = v)` over the unknowns u. A value
that is not confirmed may be unreachable: after `bl ext; cmp r1, #0; bne b`, both
`movs` and the `cmp` depend on what `ext` returns in r1; if it always returns 0, the
`cmp` never shows z. Such values stay in B_m (the set must be complete) and are
listed as `unconfirmed`; B_m is exact when there are none. Executions without
unknowns are enumerated first, so that a value they can show is confirmed without
the quantifier. Every confirmed value keeps its model as a witness input.

Step 4 checks both attributes concretely, independently of the symbolic semantics:
each confirmed value's witness is replayed in Unicorn and must show it (else the
monitor point is not exact), and a sweep of valid inputs must show no value outside
B_m (else it is not complete, and the run fails). The sweep can only find a
counterexample, not prove completeness. The P-code semantics themselves (pypcode's
SLEIGH specification plus Stage 3's Z3 translation) are tested against Unicorn
instruction by instruction (`tests/stage3`).

### Detection rule

A monitor point reads the whole NZCV, including flags its instruction does not
write (they carry the previous flag-setting instruction's values). A run is
detected by m if some execution of m shows NZCV ∉ B_m, i.e. the bit of that value
is clear in the 16-bit mask of m (`mask` in the JSON). With complete sets no
fault-free run is ever flagged; the campaign checks this on every golden run.

### Fault models

Each model is named, injected on its own and reported on its own. Rates of
different models are never added up.

| Model | Name | What goes wrong | Applies to | Values |
| --- | --- | --- | --- | --- |
| `skip` | instruction skip | the instruction does nothing (a NOP of the same size runs in its place) | every instruction | 1 |
| `reg-writeback` | register write-back corruption | a destination register (r0-r12, lr) receives a wrong value; flags as computed | instructions that write one of them | 34 per register |
| `reg-file` | register corruption | a named register is wrong right after the instruction | every instruction; registers from Stage 1's `--regs` or `--fault-regs` | 34 per register |
| `computation` | computation corruption | the result is wrong inside the datapath: the destination and the N and Z flags the instruction sets follow it (C and V as computed) | data processing with one destination register (no memory access, no branch) | 34 |
| `memory-data` | memory data corruption | a load reads wrong data (memory keeps the right value), or a store writes wrong data | loads and stores (each access separately) | 8w + 2 per access of w bytes |
| `flag` | flag corruption | one flag the instruction writes is flipped | flag-setting instructions | 1 per written flag |

The 34 values are the 32 single-bit flips, all zeros and all ones. A model that
does not apply to the fault site is refused with the reason (computation of a
load: "a memory access is not a computation"; flag of `addw`: "the instruction
writes no flag"). Models Stage 3 does not implement are refused by name: pc /
control-flow corruption, instruction replacement (opcode corruption), memory address
corruption, multiple faults in one run. By default the campaign uses the model that
matches Stage 1's: `data` → `reg-writeback`, `skip` → `skip`, `regs` → `reg-file`;
`--fault-models` lists others.

### Runs, effects and rates

- **Inputs.** Step 2 records which registers the site reads at each execution. If
  every execution reads exactly one input element (poly_tomsg at `0x32`: execution
  k reads `a[8k+1]`), the campaign sweeps that element over its whole range:
  input t faults execution k = t mod K, with element value number t; the other
  elements are random. For poly_tomsg, 3329 inputs: every value of the faulted
  coefficient is tried with every fault value. Otherwise, `--inputs N` random
  inputs (default 1000); inputs whose run never executes the site are counted and
  skipped.
- **Runs.** Each input runs to just before the faulted execution, the state is
  saved, the golden run continues without the fault, and every faulty run restarts
  from the saved state.
- **Reached, injected, activated.** Per faulty run: the faulted execution happened
  (reached); the fault was applied (injected: the NOP ran, the register or flag was
  written, the memory access happened); the architectural state right after the
  instruction (pc, r0-r12, sp, lr, NZCV, the bytes of every object and of the stack)
  differs from the golden run's (activated). A flip is always activated; setting a
  register to the value it already has, or skipping an instruction that would not
  change anything, is not. These are counts of how far the fault got; they decide
  nothing about whether the run is faulty.
- **Effect**, against the golden run, using the domain's `outputs` and `preserve`:

  | Effect | The faulty run |
  | --- | --- |
  | `crash` | stopped with an error (bad access, bad instruction) |
  | `hang` | exceeded the step limit (`--max-steps`), or never left the listing |
  | `exit-error` | left the listing other than by returning to the caller |
  | `output-corrupt` | returned; an output (object bytes, register) differs |
  | `side-effect-corrupt` | returned; outputs right, preserved state differs (preserved objects and registers, the caller's frame above sp) |
  | `ineffective` | returned; outputs and preserved state as in the golden run |

  Intermediate values (registers that are not outputs, scratch objects) do not
  count.
- **Faulty or fault-free: only the output decides.** A run is **faulty** (a
  positive) when the function's output is wrong or never delivered: `output-corrupt`,
  `crash`, `hang`, `exit-error`. A run that returns the right output is treated as a
  **fault-free run** (a negative), whatever happened inside it: `ineffective` and
  `side-effect-corrupt`. Detecting a negative is a false alarm.
- **Rates**, per model, over the runs that reached the fault:
  **TPR** = detected faulty runs / faulty runs, **FPR** = detected runs with the
  right output / runs with the right output; the report also gives TP, FN, FP and
  TN, per fault value and per monitor point (TP, FP, and the faulty runs only it
  detects). A run cannot be detected without an activated fault (its records equal
  the golden run's); the campaign counts such runs and fails if there are any. The
  benign sets stay those of fault-free runs: the flag values of a faulty run with
  the right output are not added, since the same values can occur in runs whose
  output is wrong.

### IT blocks in the concrete runs

Unicorn (QEMU) translates an IT block as a whole: it does not call the code hook for
an instruction whose IT condition fails, a stop requested inside a block takes
effect only after it, and a pc written inside a block does not skip the
instruction. Stage 3 therefore:

- records an execution when the hook is called, and evaluates no condition itself:
  a fault that changes the flags, or skips the IT instruction (the slots then run
  unconditionally), is recorded as the hardware runs it (the symbolic side also
  counts only executed instructions);
- stops a run only outside IT blocks: for a site inside a block, the saved state is
  just before that block's IT instruction;
- implements a skip by replacing the instruction with a NOP of the same size for
  that one execution (code patched, translation cache dropped, restored after it),
  so the IT state still advances and the later slots keep their conditions;
- writes register, flag and memory corruptions from the hook, which takes effect
  inside a block.

`probe_unicorn()` checks these properties of the installed Unicorn when the checks
or the campaign start, and stops with an error if one does not hold.

## 2. Input

```
python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O3.dis --fault 0x32 --noalias --json s1.json
python -m fault_prop.stage2 s1.json --json s2.json
python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json --json s3.json
python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json \
    --fault-models skip,reg-writeback,computation --json s3.json
```

| Option | Meaning |
| --- | --- |
| `--domain FILE` | the valid inputs, outputs and preserved state (required) |
| `--entry ADDR` | the function entry (default: Stage 2's first entry point) |
| `--json PATH` | result for Stage 4 |
| `--no-check` | skip the Unicorn checks |
| `--random-runs N` | random benign runs after the cover sweep (default 200) |
| `--no-campaign` | skip the fault campaign |
| `--fault-models M,...` | fault models of the campaign (default: the one matching Stage 1's) |
| `--fault-regs R,...` | registers of `reg-file` (default: Stage 1's `--regs`) |
| `--inputs N` | campaign inputs (default: the swept element's whole range, else 1000) |
| `--max-steps N` | instructions a concrete run may take before it counts as a hang (default 200000) |
| `--seed N` | random seed |

### Domain file

```
{
  "description": "...",
  "objects": {
    "msg": {"size": 32, "align": 1},
    "a":   {"size": 512, "align": 2,
            "elements": {"type": "int16", "range": [-1664, 1664]}}
  },
  "registers": {"r0": "msg", "r1": "a"},
  "memory": [["0x20000000", "0x3fffffff"]],
  "stack_bytes": 64,
  "flags": "any",
  "outputs":  {"objects": ["msg"], "registers": []},
  "preserve": {"objects": ["a"]}
}
```

- `objects`: the buffers the function reads or writes. They are disjoint, aligned,
  and lie inside one of the `memory` regions; where exactly is left open (the
  placement is symbolic too, so pointer arithmetic flags cover every placement).
  `size` is positive, `align` a power of two (default 1). `elements` gives a type
  (`int8`, `uint8`, `int16`, `uint16`, `int32`, `uint32`, little-endian) and an
  inclusive range inside the type; the size is a multiple of the element size.
  Without `elements` the contents are any bytes.
- `registers`: r0-r12 at entry, as an object name (its base address), a 32-bit
  number, or `{"range": [lo, hi]}` (signed if lo < 0, else unsigned). Other
  registers hold any value. sp points into the stack object, 8-byte aligned, with
  `stack_bytes` (a non-negative multiple of 8) below it and 64 bytes of the
  caller's frame above it; lr is the caller's return address (odd, outside the
  listing).
- `memory`: disjoint regions inside the 32-bit address space, not overlapping the
  listing or the page at `0x0f000000` (the concrete runs' return address).
- `flags`: NZCV at entry, `"any"` or a number 0-15.
- `outputs` (needed by the campaign): the objects and registers the caller gets.
- `preserve`: objects and registers that must not change; `registers` defaults to
  the AAPCS callee-saved r4-r11 and sp (minus any output). The caller's frame is
  always preserved. The golden run must leave them unchanged, or the campaign
  stops. Objects in neither list are scratch.

Unknown keys, wrong types and values out of range are errors that name the field.
A domain whose objects and stack cannot all be placed is refused.

The domain decides the sets: the same code has smaller sets on a smaller domain.
It should be the real precondition of the function, with its justification in
`description`. A domain that is too wide gives sets that are too large (faults
that land on a value some *invalid* input would give go undetected); one that is
too narrow gives false alarms on valid inputs.

## 3. Output

### Report

The symbolic run (paths, instructions, monitor executions, how each path ended),
how many sets are complete and exact, the benign set of every monitor point with
its origin (`already` or `converted`) and its number of executions (unconfirmed
values in brackets), the checks (witnesses replayed, sweep runs and executions,
values outside the sets, values the sweep did not show), and per fault site and
model: targets, inputs, fault values, reached / injected / activated runs, faulty
runs and runs with the right output, the effects with their detections, TPR and
FPR, a table per fault value (runs, activated, faulty, TP, FP) and a table per
detecting monitor point (TP, FP, faulty runs only it detects).

### JSON (`--json`)

| Key | Content |
| --- | --- |
| `domain` | the parsed domain (with `outputs` and `preserve`) and its file |
| `entry` | the entry address |
| `monitors` | per monitor point: `addr`, `text`, `origin`, `executions`, `benign` (the complete set; NZCV values, 4 bits N:Z:C:V), `confirmed`, `unconfirmed`, `complete`, `exact`, `depends_on` (unknown values its flags or path depend on), `mask` (16-bit: bit v set iff v is benign), `benign_text` (`nZCv`, upper case = set), `flags` (per flag: the values it takes), `witnesses` (confirmed value -> input) |
| `symbolic` | paths, instructions, monitor executions, branch and enumeration queries, time, notes, ends |
| `checks` | witness replay and sweep results, `ok` |
| `campaigns` | one per fault site and model: `site`, `fault` (Stage 2's label), `model`, `model_name`, `targets`, `anchor` (IT instruction, for a site in an IT block), fault values, how the inputs were chosen, golden runs and benign values outside the sets (must be empty), `faulty_effects`, `summary` (attempted, injected, activated, faulty, correct_output, TP, FN, FP, TN, TPR, FPR, `effects`, per fault value, per monitor point: `tp`, `fp`, `only_tp`), `runs`: one row per faulty run `[t, k, operand, fault, reached, injected, activated, effect, faulty, detected_by]` |
| `ok` | checks passed, no golden run flagged, no detection without an activated fault |

`runs` is the detection matrix for Stage 4: row r is detected by monitor m iff m is
in its `detected_by`; rows with `faulty` = 1 are the positives to detect, rows with
`faulty` = 0 the negatives on which a detection is a false alarm.

Exit code 0: done and `ok`; 1: a check failed; 2: error (input, domain, a fault
model that does not apply, or a program Stage 3 cannot handle completely).

## 4. Results on poly_tomsg

`poly_tomsg -O3`, fault `0x32` (`addw lr, lr, #1665`, the +1665 of coefficient
8k+1), Barrett-reduced input, output `msg`, `a` preserved
(`examples/poly_tomsg/domain.json`). Stage 2: 52 converted and 5 already
flag-setting instructions, 57 monitor points.

- One path (the loop over 32 bytes has a fixed count), 2597 instructions, 1731
  monitor executions; 154 benign values over the 57 points, from 1885 solver queries
  (about 25 s). No external call, so no unknown values: all 57 sets are complete and
  exact. Every set has 1 to 4 of the 16 values (the full table is in
  `examples/poly_tomsg/README.md`).
- Checks: 154 of 154 witnesses replayed; 3529 sweep runs (3329 cover runs and 200
  random) with 6.1 million monitor executions: no value outside the sets, and every
  value of every set also seen without its witness.
- Campaign (`--fault-models skip,reg-writeback,computation`; `flag` and
  `memory-data` do not apply to `addw`): every value of the faulted coefficient,
  3329 inputs; every run reached and injected; no golden run flagged, no detection
  without an activated fault; every faulty run returned (effects: only
  output-corrupt and ineffective, so faulty = output-corrupt).

  | Model | Runs | Faulty | Right output | TP | FP | TPR | FPR |
  | --- | --- | --- | --- | --- | --- | --- | --- |
  | instruction skip | 3329 | 1664 | 1665 | 0 | 1 | **0.00 %** | 0.06 % |
  | register write-back corruption | 113,186 | 38,812 | 74,374 | 17,661 | 26,245 | **45.50 %** | **35.29 %** |
  | computation corruption | 113,186 | 38,812 | 74,374 | 17,661 | 26,245 | **45.50 %** | **35.29 %** |

  `addw` sets no flags, so computation corruption gives the same runs as write-back
  corruption here. A third of the write-back runs that leave `msg` right are
  flagged anyway: flips of bits 29-31 always are (9987 runs), and so are many flips
  of bits 15 and 17-25.

The undetected faulty runs are the faults whose wrong value is still a value a
valid coefficient could produce: skipping the `addw` leaves `lr = 2a`, inside the
range of `2a + 1665`, and the flags of the following instructions depend only on
sign and range, so they look benign (none of the 1664 faulty skips and none of
the 1665 faulty "all ones" is detected). Flips of bits 8-14, 24 and 26-28 move
the value within such ranges as well. That is the limit of a flag check on this code
with these sets, and the baseline Stage 4 has to keep (TPR 45.50 % at FPR
35.29 % for write-back corruption, every monitor point checked). For write-back
corruption, `0x42`, `0x46`, `0x4a` and `0x54` detect the same runs, all of which
`0x3e` detects too; `0x36`, `0x3a` and `0x3e` together detect every detected run,
and each of them detects faulty runs the other two miss. Their false alarms differ
widely: `0x3e` raises 23,442 for 7304 faulty runs, `0x36` 5620 for 4368.

## 5. Limitations

- **Relative to the domain.** The sets are complete for the inputs the domain
  describes and the assumptions above (AAPCS calls, the stack frame, lr). Inputs
  outside the domain may show other values (false alarms); a domain wider than the
  real one hides faults.
- **One function, its listing.** The entry is one function; calls to code outside
  the listing are summarised (r0-r3, r12, the flags, every object and the stack
  below sp become unknown values). Values that need an unknown to take a
  particular value are unconfirmed, and their monitor point is not exact. A
  branch or tail call outside the listing stops Stage 3.
- **Input-dependent loops** are explored path by path, up to `max_paths` (64) and
  `max_steps` per path; beyond that Stage 3 stops. Code with long data-dependent
  loops (rejection sampling, variable-time code) needs a smaller domain or a
  different method.
- **Per monitor point, not per execution.** B_m is the union over all executions
  of m. Sets per execution (B_m at the k-th execution) can be smaller and detect
  more, at the cost of a counter in the check; they are not computed here.
- **Flags only.** A monitor point reads NZCV; values (as opposed to flags) and the
  Q/GE flags are not checked.
- **The campaign is a sample.** One fault per run, at one execution of the site,
  with the values listed per model; the models are ISA-level descriptions of a
  glitch, not measured fault behaviour. Computation corruption sets N and Z from
  the wrong result and keeps C and V as computed (a corrupted adder could change
  them too). Effects are judged on this function's outputs and preserved state.
- **Not implemented:** pc / control-flow corruption, instruction replacement,
  memory address corruption, several faults in one run, faults at an execution
  skipped by its IT condition (only executed instructions are faulted).
- **Inserted checks are not modelled.** The cost and timing of reading the flags
  (`mrs`, a compare, a free register, IT blocks) and the effect of the extra code on
  the glitch are left to Stage 4 and the hardware.
