# Stage 3: benign flag sets and detection

Stage 2 gives the converted program and its monitor points: instructions that set
the flags and that a run-time check could read them after. Stage 3 answers, for
every monitor point m, which NZCV values m can show in a fault-free run with a valid
input: its **benign set** B_m. A run is flagged when some execution of m shows a
value outside B_m. Stage 3 then runs a fault campaign and records, per faulty run,
which monitor points detect it. That detection matrix, with the best TPR (every
monitor point checked), is the input of Stage 4, which looks for the cheapest set of
monitor points that keeps it.

## 1. What Stage 3 does

| Step | Module | Does |
| --- | --- | --- |
| 1 | `step1_load` | reads the Stage-2 JSON (refused if its verification failed) and the input domain: objects, element ranges, registers, memory regions, stack, NZCV at entry |
| 2 | `step2_symexec` | executes the P-code of the converted program symbolically (Z3 bit-vectors) from the entry, over the domain, and records the NZCV term of every monitor execution with its path condition |
| 3 | `step3_benign` | per execution: asks the solver for an NZCV value not yet in B_m, adds it, repeats until unsat. Every value comes with a model (a witness input) |
| 4 | `step4_concrete` | Unicorn: replays every witness (m must show its value), and sweeps valid inputs (every element value at every position, then random inputs) checking that nothing outside B_m appears |
| 5 | `step5_campaign` | fault campaign: per input, the golden run and 35 faulty runs (skip, 32 bit flips, 0, all ones of the result); effective runs, detecting monitor points, TPR |
| 6 | `step6_report` | report and JSON |

### Benign sets are complete

"Complete" is the guarantee the user asked for: every NZCV value a monitor point can
show in a fault-free run with a valid input is in its set. It rests on three things.

1. **Every path, every execution.** The symbolic execution starts from a state
   that stands for every valid input at once (symbolic elements, symbolic object
   placement, symbolic registers and flags). At a branch whose condition depends on
   the input both sides are explored (the solver decides which ones are feasible),
   and loops are unrolled as the program runs them, so every execution of every
   monitor point on every feasible path is recorded with its own NZCV term. If a
   path does not end (more than `max_steps` instructions), or there are more than
   `max_paths` paths, Stage 3 stops with an error rather than give a partial set.
2. **Exact terms.** Registers, flags and the bytes of the domain's objects are exact
   Z3 terms over the inputs; addresses are resolved to (object, offset), so a load
   reads exactly what was stored. Nothing is widened or abstracted. Where the
   program does something the domain does not describe, Stage 3 either stops (a
   store outside every object, an indirect jump to an unknown target, an external
   call that gets a pointer into the caller's frame) or uses an unconstrained value
   and marks the monitor points that depend on it as *inexact* (a load outside every
   object, the result of an external call). An unconstrained value keeps the set
   complete, it can only add values that no real run shows.
3. **Enumeration until unsat.** For each execution e of m, the solver gets
   `domain ∧ path(e) ∧ nzcv(e) ∉ B_m` until it answers unsat (an `unknown` stops
   Stage 3). At that point no valid input on that path gives a new value. Across all
   executions, B_m is the set of values m can show. The sets are per monitor point,
   not per execution: m can show any value of B_m at any execution.

Every value also has a witness (the satisfying model), so the sets are **exact**
as well: no value is in B_m without a valid input that produces it. Step 4 checks
both directions concretely, independently of the symbolic semantics: each witness is
replayed in Unicorn and must show its value (exactness), and a sweep of valid inputs
must show no value outside B_m (a check of completeness, which can only find a
counterexample, not prove it). The P-code semantics themselves (pypcode's SLEIGH
specification plus Stage 3's Z3 translation) are tested against Unicorn
instruction by instruction (`tests/stage3`).

### Detection rule

A monitor point reads the whole NZCV, including flags its instruction does not
write (they carry the previous flag-setting instruction's values). A run is
detected by m if some execution of m shows NZCV ∉ B_m, i.e. the bit of that value
is clear in the 16-bit mask of m (`mask` in the JSON). With complete sets no
fault-free run is ever flagged; the campaign checks this on every golden run.

### Fault campaign

Per fault of the Stage-2 result (the site and its model):

- **Fault values.** Data model: the instruction is skipped, one bit of its result
  is flipped (each of the 32 bits of each destination register), or the result is
  0 or all ones: 35 values for one destination. Skip model: the skip. Regs model:
  the flips, 0 and all ones of the named registers.
- **Inputs.** Step 2 records which registers the site reads at each execution. If
  every execution reads exactly one input element (poly_tomsg at `0x32`: execution
  k reads `a[8k+1]`), the campaign sweeps that element over its whole range:
  input t faults execution k = t mod K, with element value number t; the other
  elements are random. For poly_tomsg, 3329 inputs: every value of the faulted
  coefficient is tried with every fault value. Otherwise, `--inputs N` random inputs
  (default 1000).
- **Runs.** Each input runs to the site, the state is saved, the golden run
  continues without the fault, and every faulty run restarts from the saved state.
- **Effective.** A faulty run is effective if its outcome differs from the golden
  run: the end (normal, crash, step limit, exit address), r0/r1, or any byte of the
  domain's objects other than the stack.
- **TPR.** Reported over all faulty runs and over the effective ones. A detected
  run that is not effective is listed as a false alarm on an ineffective fault;
  which runs count as positives is Stage 4's choice.

## 2. Input

```
python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O3.dis --fault 0x32 --noalias --json s1.json
python -m fault_prop.stage2 s1.json --json s2.json
python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json --json s3.json
```

| Option | Meaning |
| --- | --- |
| `--domain FILE` | the valid inputs (required) |
| `--entry ADDR` | the function entry (default: Stage 2's first entry point) |
| `--json PATH` | result for Stage 4 |
| `--no-check` | skip the Unicorn checks |
| `--random-runs N` | random benign runs after the cover sweep (default 200) |
| `--no-campaign` | skip the fault campaign |
| `--inputs N` | campaign inputs (default: the swept element's whole range, else 1000) |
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
  "flags": "any"
}
```

- `objects`: the buffers the function reads or writes. They are disjoint, aligned,
  and lie inside one of the `memory` regions; where exactly is left open (the
  placement is symbolic too, so pointer arithmetic flags cover every placement).
  `elements` gives a type (`int8`, `uint8`, `int16`, `uint16`, `int32`, `uint32`,
  little-endian) and an inclusive range; without it the contents are any bytes.
- `registers`: r0-r12 at entry, as an object name (its base address), a number or
  `{"range": [lo, hi]}`. Other registers hold any value. sp points into the stack
  object, 8-byte aligned, with `stack_bytes` below it and 64 bytes of the caller's
  frame above it; lr is the caller's return address (odd, outside the listing).
- `flags`: NZCV at entry, `"any"` or a number 0-15.

The domain decides the sets: the same code has smaller sets on a smaller domain.
It should be the real precondition of the function, with its justification in
`description`. A domain that is too wide gives sets that are too large (faults
that land on a value some *invalid* input would give go undetected); one that is
too narrow gives false alarms on valid inputs. A domain without any valid input is
refused.

## 3. Output

### Report

The symbolic run (paths, instructions, monitor executions, how each path ended),
the benign set of every monitor point with its origin (`already` or `converted`)
and its number of executions, the checks (witnesses replayed, sweep runs and
executions, values outside the sets, values only the witnesses showed), and per
fault: the inputs, the fault values, runs, effective runs, TPR over effective and
all runs, a table per fault value and a table per detecting monitor point (runs it
detects, effective ones, and runs only it detects).

### JSON (`--json`)

| Key | Content |
| --- | --- |
| `domain` | the parsed domain and its file |
| `entry` | the entry address |
| `monitors` | per monitor point: `addr`, `text`, `origin`, `executions`, `benign` (NZCV values, 4 bits N:Z:C:V), `mask` (16-bit: bit v set iff v is benign), `benign_text` (`nZCv`, upper case = set), `exact`, `flags` (per flag: the values it takes), `witnesses` (value -> input) |
| `symbolic` | paths, instructions, monitor executions, solver queries and time, notes, ends |
| `checks` | witness replay and sweep results, `ok` |
| `campaigns` | per fault: site, model, fault values, how the inputs were chosen, golden runs and benign values outside the sets (must be empty), `summary` (runs, effective, detected, TPRs, per fault value, per monitor point), `runs`: one row per faulty run `[t, k, operand, fault, status, effective, detected_by]` |
| `ok` | checks passed and no golden run was flagged |

`runs` is the detection matrix for Stage 4: row r is detected by monitor m iff m is
in its `detected_by`.

Exit code 0: done and `ok`; 1: a check failed; 2: error (input, domain, or a program
Stage 3 cannot handle completely).

## 4. Results on poly_tomsg

`poly_tomsg -O3`, fault `0x32` (`addw lr, lr, #1665`, the +1665 of coefficient
8k+1), Barrett-reduced input (`examples/poly_tomsg/domain.json`). Stage 2: 52
converted and 5 already flag-setting instructions, 57 monitor points.

- One path (the loop over 32 bytes has a fixed count), 2597 instructions, 1731
  monitor executions; 154 benign values over the 57 points, from 1885 solver queries
  (about 20 s). Every set has 1 to 4 of the 16 values (the full table is in
  `examples/poly_tomsg/README.md`).
- Checks: 154 of 154 witnesses replayed; 3529 sweep runs (3329 cover runs and 200
  random) with 6.1 million monitor executions: no value outside the sets, and every
  value of every set also seen without its witness.
- Campaign: 116,515 faulty runs (3329 values of the coefficient × 35 fault values),
  all ending normally; no golden run flagged. 40,476 runs are effective (the message
  bit changes), 17,661 of them detected: **TPR 43.6 % of the effective runs** (37.7 %
  of all faulty runs; 26,246 detected runs did not change the message). Detection
  comes from the next instructions of the same coefficient (`0x36`, `0x3a`, `0x3e`,
  `0x42`, `0x46`, `0x4a`) and from `0x54`, whose V flag is the one `0x3e` left.

The undetected effective runs are the faults whose wrong value is still a value a
valid coefficient could produce: skipping the `addw` leaves `lr = 2a`, inside the
range of `2a + 1665`, and the flags of the following instructions depend only on
sign and range, so they look benign (none of the 1664 effective skips and none of
the 1665 effective "all ones" is detected). Flips of bits 8-14, 24 and 26-28 move
the value within such ranges as well. That is the limit of a flag check on this code
with these sets, and the baseline Stage 4 has to keep. `0x42`, `0x46`, `0x4a` and
`0x54` detect the same runs, all of which `0x3e` detects too; `0x36`, `0x3a` and
`0x3e` together detect every detected run, and each of them detects runs the other
two miss.

## 5. Limitations

- **Relative to the domain.** The sets are complete for the inputs the domain
  describes and the assumptions above (AAPCS calls, the stack frame, lr). Inputs
  outside the domain may show other values (false alarms); a domain wider than the
  real one hides faults.
- **One function, its listing.** The entry is one function; calls to code outside
  the listing are summarised (r0-r3, r12, flags and every object written by the
  callee). Their monitor points become inexact.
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
  with 35 values per destination; the skip and the data values are ISA-level
  models of a glitch, not measured fault behaviour. Effective means the output of
  this function changes.
- **Inserted checks are not modelled.** The cost and timing of reading the flags
  (`mrs`, a compare, a free register, IT blocks) and the effect of the extra code on
  the glitch are left to Stage 4 and the hardware.
