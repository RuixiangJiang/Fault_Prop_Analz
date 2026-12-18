# Stage 3: invariant probes and detection

Stage 2 gives the program that runs and the faults. A fault can only show at its
site and in its forward slice, the instructions it can reach (Stage 1, per fault
model). Stage 3 finds, at every such place, properties of the registers that every
valid input keeps (**invariants**: ranges, known bits, bit relations, relations
between registers), proves them with an SMT solver, and turns each into **active
probes**: short flag-setting instruction sequences (`cmp`, `tst`, `eor`, `sub`).
Where the program's own instruction sets flags, those flags are a **passive probe**
(no instruction). Every probe has a **benign set**, the flag values it shows in
every fault-free run with a valid input; a run is detected when a probe shows flags
outside its set. Probes check only what can still change the outcome: a backward
bit-level analysis from the function's outputs gives, at every point, the bits of
each register and the flags that can reach them (**output-sensitive bits**); a
register whose output-sensitive bits form a narrower field is checked on that field
alone, and a passive probe observes only those flags. Stage 3 then runs a fault
campaign, one named fault model at a time, and records per faulty run which probes
detect it.

Stage 3 maximises detection without counting cost: all probes together give its
TPR. It does not cheat: no probe can fire on a fault-free run (the solver proves it
for every valid input, and the fault-free run of every campaign input checks it), and no
probe recomputes the region (each checks one register, or one register against one
other, at one point). Stage 4 keeps that TPR at the least cost, from the detection
matrix and the cost data of every probe.

## 1. What Stage 3 does

| Step | Module | Does |
| --- | --- | --- |
| 1 | `step1_load` | reads the Stage-2 JSON (refused if its verification failed) and the input domain, checking every field |
| 2 | `step2_symexec` | executes the P-code of the program symbolically (Z3 bit-vectors) from the entry, over the domain, and records the terms of r0-r12, lr, sp and N:Z:C:V at every pass through a probe point, with the path condition |
| 3 | `step3_invariants` | candidate points (fault site and slice, per fault model); per candidate register: intervals, known bits, bit relations and register relations, proved over every pass; the same for its output-sensitive field, if narrower |
| 4 | `step4_probes` | the template library: active probes per invariant (of the output-sensitive field, if narrower), assembled (GNU as) and lifted, and a passive probe per flag-writing point whose flags can reach the outputs; benign set of each by solver enumeration; run-time check; cost data |
| 5 | `step5_concrete` | Unicorn runs; fault injection (also inside IT blocks); registers and flags recorded at the probe points |
| 6 | `step6_campaign` | fault campaign per fault model: golden run, faulty runs; reached, injected, activated; effect class; detecting probes; rates |
| 7 | `step7_report` | report and JSON |
| - | `faults` | the fault models, their validation and fault values, and the campaign's result types; needs no Unicorn, so the analysis alone (`--no-campaign`) runs without it, and the fault models are checked in both modes |
| - | `outbits` | output-sensitive bits: a backward bit-level data-flow analysis of the P-code from the outputs; per point, the bits of every register and the flags that can still change the outcome |
| - | `plan` | the campaign's plan and its coverage: the (execution, value) pairs of a sweep, the execution a random input faults, the size limits; pure functions, no Unicorn |

### Candidate points

The slice is computed for every fault model the campaign uses (`--fault-models`,
default Stage 1's), with Stage 1 on the program that runs, seeded with exactly what
the model corrupts:

| Model | Stage 1 slice |
| --- | --- |
| `skip` | skip model (destinations and flags stale, a skipped branch falls through) |
| `reg-writeback` | regs model, the destination registers |
| `computation` | regs model, the destination and the N, Z it writes |
| `reg-file` | regs model, `--fault-regs` (default Stage 1's `--regs`) |
| `flag` | regs model, the flags the instruction writes |
| `memory-data` | a load: regs model, the registers its faulted words go to (sp included); a store: data model (the memory it writes) |

The slices start at the function's entry (`--entry`, default Stage 2's first entry
point) and nowhere else (Stage 1's `CFG.build(..., exclusive_entries=True)`: the
first instruction and the function symbols are not entries too, so code reachable
only from them is not in a slice), where lr holds the caller's return address. The fault site and every
instruction of a slice that does not branch and writes a register a probe can read
(r0-r12, lr, sp) or a flag is a candidate; at the site of a `reg-file` fault, the
corrupted registers count as written (a `nop` site with `--fault-regs r0` is a point
for r0). Its registers
get invariants and active probes; if it writes a flag, the program's own N:Z:C:V
right after it is a passive probe (its flags that can reach the outputs, see
Output-sensitive bits): after `cmp r0, #0` with r0 always 0 and read by `bne` it is
always Z, and a fault that only flips Z shows there and nowhere else. The probe point
is right after the instruction. A probe cannot go inside an IT block (it would
become part of the block), so for an instruction in an IT block the point is right
after the block: the registers and flags there, whether or not each slot ran. Points
of every fault and model are merged (each lists its "fault model" labels).

The other instructions of a site or slice are listed as **unobserved**, with the
reason: a branch, call or return (writes pc), a store (writes only memory: a load of
the slice reads it later), an IT instruction (its slots are points). Instructions
outside the slices see the same values with and without the fault, so a probe there
could never detect anything.

**Scratch registers and liveness.** Free registers after a point come from a
fault-free liveness analysis in which a return to the caller reads the domain's
output and preserved registers and sp (`outputs.registers` may name r12, which the
AAPCS treats as dead at a return).

### Invariants

**Every path, every pass.** The symbolic execution starts from a state that stands
for every valid input at once (symbolic elements, symbolic object placement,
symbolic registers and flags). At a branch whose condition depends on the input
both sides are explored, and loops are unrolled as the program runs them, so every
pass through every point on every feasible path is recorded with its own terms. The
feasibility of each side of a branch must be sat or unsat: a solver `unknown` stops
Stage 3. So does a path longer than `max_steps`, more than `max_paths` paths, and
control going anywhere but an instruction of the listing or the caller (a branch
outside the listing, a fall through its end, a jump into the middle of an
instruction).

**Exact terms, unknown values.** Registers, flags and the bytes of the domain's
objects are exact Z3 terms over the inputs; addresses are resolved to (object,
offset), so a load reads exactly what was stored. Where the program does something
the domain does not describe, Stage 3 either stops (a store outside every object, an
indirect jump to an unknown target, an external call that can reach the caller's
frame, a load from a literal pool) or uses an **unknown value**: what a call to code
outside the listing may change (r0-r3, r12, every flag it may write - N, Z, C, V, Q
and GE - every object, the stack below sp, and its stack arguments), a load outside
every object. An unknown value is a free variable: every invariant holds whatever
it is.

**External calls and the caller's frame.** The frame from sp up to the top of the
stack is kept across a call, so the callee must not be able to reach it. Every
value the callee receives is checked: r0-r3, every word of every object, and its
stack arguments. If one can point into `[sp, top of the stack)` under the path
condition, the solver gives an example (`r0 ... (e.g. sp + 0x0)`) and Stage 3 stops.
This works for any form of address (`sp + r1` with r1 from the domain, an address
stored in an object). Only values derived from sp are checked: inputs, constants
and earlier calls' results predate the frame and are taken not to point into it.
The callee's stack arguments are `call_stack_args` words at sp (domain, default 0);
the callee owns them and may write them, so they become unknown.

**The union.** For a candidate register x with passes (P_i, t_i), the solver works
on `domain ∧ (sel = i → P_i ∧ X = t_i)` for every i: a model is a valid input and
one pass. Passes that are the same computation on different elements of one object
(a loop over an array: `a[8k+1]` for k = 0..31) are renamed (each object's elements
in the order they first occur) and collapse into one group; elements of one object
share one range and are independent, so one representative takes the same values.
poly_tomsg's 32 passes per point become one.

For each candidate register:

- **Intervals.** Interval arithmetic over the terms (abstract interpretation) gives
  sound bounds. A term linear in the inputs (add, sub, negation, multiplication and
  left shift by constants, extensions that cannot wrap) keeps its affine form
  `c0 + Σ c_i v_i`, whose interval over the input ranges is exact: `(2a + 1665) * 63`
  is not the product of two independent intervals. A bound that some pass reaches
  (one sat query) is the exact bound. Otherwise a bitwise search finds it: from the
  best value so far (from the samples), for each bit from the top that it lacks, the
  solver is asked for a value with the same higher bits and that bit set (sat: the
  model is the new best; unsat: the bit stays 0); prefixes above the interval-
  arithmetic bound need no query. The signed interval is the same search on
  `X xor 2^31`. The unsigned interval follows from the signed one when that excludes
  0; when it holds 0, the unsigned bounds are the smallest non-negative and the
  largest negative value (interval arithmetic if a pass reaches both ends, else the
  same search): x in {-3, ..., -1, 1, ..., 3} has the signed interval [-3, 3] and
  the unsigned [1, 0xffffffff], which excludes 0.
- **Known bits.** Bits that take one value in every pass: bits the intervals
  already fix need no query (they are marked implied); for each other bit that no
  sample has shown both ways, one query.
- **Bit relations.** `bit i = bit j` or `bit i != bit j` in every pass. Every one of
  the up to 496 pairs of bits that are not known is a candidate if the samples (and
  the solver's models so far) show it; it is proved (unsat of its negation) unless
  proven relations already imply it (union-find with parity) or the intervals and
  known bits do; a failed proof's model joins the samples and removes the pairs it
  refutes. Values {0, 2, 5, 7} sampled as 0 and 7 make bits 0-2 look equal: bit 1 =
  bit 0 and bit 2 = bit 1 fail, and bit 2 = bit 0 is still proved. Each class of
  related bits is kept as a chain of consecutive members (by transitivity the chain
  holds iff every pair holds), without the links the intervals imply.
- **Register relations.** `x = c + (y << k)` or `x = c - (y << k)` for another
  register y at the same pass (k = 0: equality or a constant difference). Every
  (sign, k) the samples allow (they fix c) is a candidate and is proved by the
  solver; a failed proof's model joins the samples and removes the candidates it
  refutes, and every proven relation is kept. Samples x = y in {0, 0x80000000} allow
  both `x = y` and `x = -y`; for x + y = 0 the first fails and the second is proved.
  When two candidate registers of a point are related, each direction is searched
  and proved on its own (`x = y << 2` does not give `y = x >> 2`, and on
  output-sensitive bits the two directions check different bits); step 4 builds a
  probe once per check.

Samples are valid inputs drawn from the domain (`--samples`, default 32), evaluated
on the terms; a sample counts for a pass only if it satisfies the pass's path
condition. A rare value may never show (a register that is 1 for 1 % of the inputs
is 0 in all 32 samples 72 % of the time), so at every point the solver first takes
one model if no sample reaches the point, then, for every register the samples show
with one value, looks for a pass where it differs: the model joins the point's
samples, or unsat proves the register constant there. A point whose instruction
writes only flags (`cmp`, `tst`) has no register to analyse and gets no such search
(its passive probe's benign set is enumerated directly). Samples only propose: every
relation kept is proved (its negation is unsat over the union).

In the solver's terms, the elements of a domain object and the unconstrained values
(an external call's result, a load outside the objects, bytes of an object without
elements) are renamed in separate namespaces (`~obj:<name>[i]` with the object's
range, `~unknown[i]`), so an object may have any name, `free` or `unknown` included,
without constraining an unknown value. Which values are unknown is known by
provenance, not by name: step 2 records the names it makes for them, and the domain
the byte variables of objects without elements (an object called `unknownBuffer`
has bytes `unknownBuffer.byte<k>`, which are not unknown inputs).

**Completeness.** A solver `unknown` (the per-query `--timeout`) gives up only what
it concerns, soundly, and each kind of search records whether it finished:
`bounds_complete` (an unknown bound becomes the widest value with the bits decided so
far), `bits_complete` (a bit not known, a bit relation not kept), `relations_complete`
(a relation candidate undecided, or 64 proofs for one register), and
`diversification_complete` (the search for second values) per invariant (`tight` =
bounds and bits); `possible_complete` per probe (an unfinished enumeration of what
the probe's last instruction can show is taken as every observed value, so the
branch choice stays sound); and a probe whose benign set was not finished is
dropped. `analysis_complete` (JSON) is the conjunction of all of them,
`completeness` gives each kind, `incomplete` lists the parts.
`values` counts the 32-bit values inside both intervals with the known bits; its
log2 is the register's free bits, and 32 minus that is the slack a probe can use.

### Output-sensitive bits

Only the output decides whether a run is faulty (see Runs, effects and rates): a
fault whose effect stays in bits the outputs never read leaves the output right, and
a probe that checks those bits can only raise a false alarm. `outbits.py` computes,
for every instruction, the bits of each register right after it (and the flags) that
may still change the outcome, by a backward bit-level data-flow analysis of the raw
P-code from the outputs, iterated to a fixpoint over loops:

- **Seeds.** At a return, the domain's output registers (all 32 bits) and the return
  target; every bit a store writes (`strb`: the low 8 bits) and its address; every
  load address; every branch condition and indirect target (a corrupted address or
  decision can crash, hang or take the other path, which counts as a fault). A call,
  an indirect jump that is not a return, or a jump out of the program demands every
  register and flag (the code there is unknown). Memory is not tracked: every stored
  bit is demanded, so a value spilled and reloaded is never missed.
- **Transfer** from the demand d on an operation's result to its operands:

| P-code | Demanded of the operand |
| --- | --- |
| `COPY`, `INT_NEGATE`, `INT_XOR` | d |
| `INT_AND x, #c` | d & c (masked bits are dropped) |
| `INT_OR x, #c` | d & ~c (bits forced to 1 are dropped) |
| `INT_LEFT x, #s` / `INT_RIGHT x, #s` | d >> s / d << s (bits shifted out are dropped) |
| `INT_SRIGHT x, #s` | d << s, and the sign bit if d reads a copy of it (`asr #31`: the sign alone) |
| `SUBPIECE x, #k` | d << 8k (`strb`: the low byte) |
| `INT_ZEXT`, `INT_SEXT` | the low part (and the sign bit if the extension is read) |
| `INT_ADD`, `INT_SUB`, `INT_MULT`, `INT_2COMP` | every bit up to the highest bit of d (carries and borrows only move up; a product's low bits need only the operands' low bits) |
| `INT_SLESS x, #0` (the N flag) | the sign bit |
| other compares, `INT_CARRY`, `INT_SCARRY`, `INT_SBORROW`, division, ... | every bit, if the result is demanded |
| a shift by a register | the amount in full; x on the side the shift reads from |

  Constants computed inside an instruction are folded first (SLEIGH builds `ubfx`'s
  shift amounts in temporaries: `ubfx r3, r3, #22, #4` demands bits 22-25). An
  instruction under an IT condition may not run, so the demand after it also passes
  through unchanged.
- **Sound by construction**: a bit outside the mask cannot reach an output, a store,
  an address or a branch on any path, so a fault confined to it leaves the output
  right. The campaign checks it on the data: at poly_tomsg's site the write-back
  flips of lr's bits 29-31, outside the mask, never change the message; at
  decompose's, the flips of r3's bits 26-31.

**Two probe sets.** Output sensitivity says whether a change of a register can reach
the outputs; it does not say whether the register helps to detect a change of
another (a dead register can be the reference that shows a live one is wrong). So
Stage 3 keeps both views as candidates (`--probe-mode`):

- **original**: the probes of the whole registers and every flag (they also check
  bits and flags that cannot reach the outputs);
- **projected** (output-sensitive): the same templates on only what can reach the
  outputs;
- **combined** (default): both sets, for Stage 4 to choose from. A probe that is the
  same in both (a register all of whose bits count, a relation of such a register)
  is built once and belongs to each set (`family` `both`). With `--probe-mode
  original` no output-sensitive bit is computed, and every probe is `original`. All probes together are
  the original set's detection plus the projected set's, which is the most a probe
  set detects but not the fewest false alarms: the report and the JSON also give the
  rates of each set alone (`by_family`); choosing among them is Stage 4's.

The projected set, at a point:

- A register none of whose bits can reach the outputs gets no probe of its own.
- A register whose output-sensitive bits form a narrower contiguous field (bits lo
  to hi) is checked on that field, moved to the top of a scratch register so that its
  signed and unsigned order are the field's own: `lsl.w v, x, #(31 - hi)` for a field
  from bit 0, `lsr.w v, x, #lo` ; `lsl.w v, v, #lo` for one up to bit 31,
  `ubfx v, x, #lo, #w` ; `lsl.w v, v, #(32 - w)` otherwise (`mov v, sp` first for sp).
  A mask with holes is taken exactly, `x & mask` (`and.w v, x, #mask`, `bic.w` with
  its complement, or `movw`/`movt` and `and.w`), so the bits in the holes are not
  checked (sp keeps the field the mask spans: it cannot be an `and` operand). Step 3
  proves the projected value's own invariant (intervals, known bits, bit relations,
  on the projected terms; the bits the projection clears are zero by construction),
  and the templates check it like a register: at poly_tomsg's site only bits 0-28 of
  lr reach the message, and lr in [-1663, 4993], odd, becomes `(lr << 3)` in
  [-13304, 39944] with bit 3 set: `lsl.w` plus the same range and parity checks. A
  projected value that takes every value gets no interval or bit probe.
- A register relation `x = c ± (y << k)` is a check of x with y as the reference,
  whatever y's own output-sensitive bits (y may be dead: `mov r0, r1` with r1 any
  value and r0 the output gives `cmp r0, r1`, the one probe that detects anything).
  When every bit of x counts it is probed as is (in both sets); when only part of x
  does, on those bits: z = c ± (y << k) into a scratch register, `eor` with x, and
  Z must be set by a test of the kept bits (`tst`, or `lsls`/`lsrs` for a field
  `tst` cannot encode). xor, not subtraction: a borrow from below must not leak into
  the kept bits. A relation of a register none of whose bits count is only in the
  original set. When both registers are candidates, each direction is a relation of
  its own register (proved on its own) and checks that register's kept bits; two
  relation probes that flag the same register values are one probe, in the union of
  their sets: over all bits, or on a low field (mod 2^w), and without a shift,
  `x = c ± y` is `y = ∓c ± x`, and `(x ^ y) & m` is symmetric. On a field above bit 0
  a sign or a constant brings borrows from below that differ between the directions,
  and with a shift the reverse is another relation: those stay separate (r0 = r1
  with only r0's low byte and r1's second byte reaching the output gives the whole
  relation once and one projected relation per direction).
- A passive probe observes only the flags that can reach the outputs (after `cmp r0,
  #0` read by `bne`: Z alone), and there is none where no flag can.

The report and the JSON keep the invariant of the whole register too (`output_mask`
and `projection` next to it). Without the domain's `outputs` nothing can be narrowed:
the two sets are one (with a note).

### Probes

Template library (x: the candidate register; t, u: scratch registers; a register
narrowed to its output-sensitive field is first moved into a scratch register v, see
above, and the templates check v):

| Invariant | Probe | Observes |
| --- | --- | --- |
| x = v (one value) | `cmp x, #v` | Z |
| range [lo, hi] | `sub t, x, #lo` ; `cmp t, #(hi - lo)` | C Z |
| signed lower bound | `cmp x, #lo` | N V |
| signed upper bound | `cmp x, #hi` | N Z V |
| unsigned lower bound | `cmp x, #lo` | C |
| unsigned upper bound | `cmp x, #hi` | C Z |
| known bits, all 0 | `tst x, #M` | Z |
| known bits, mixed | `eor t, x, #P` ; `tst t, #M` | Z |
| one known bit | `tst x, #(1 << b)` | Z |
| bit relations | `eor t, x, x, lsr #d` ; [`eor t, t, #D`] ; `tst t, #M` | Z |
| x = y << k | `cmp x, y, lsl #k` | Z |
| x = -(y << k) | `cmn x, y, lsl #k` | Z |
| x = c ± (y << k) | `sub`/`add t, x, y, lsl #k` ; `cmp t, #c` | Z |

| the program's flags (passive) | none | N Z C V (those that can reach the outputs) |

A range, signed or unsigned, is an arc of the 32-bit circle: `x - lo` moves it to
`[0, hi - lo]`, one unsigned compare. In a bit-relation probe, bit j of t is
`bit j xor bit j+d`; D flips the bits that must differ. One known bit uses `tst`
(no scratch register; `lsrs` would need one). sp cannot be an operand of `tst`,
`eor` or a shifted register in Thumb-2, so a probe that reads sp reads a copy
(`mov v, sp` first).

A probe is built only for what another probe of the same register does not already
check: a bound only for a side that is not the end of the 32-bit range, the
unsigned interval only if it excludes values the signed one allows (and the
reverse; when the two are the same set, the signed one; equal counts are not equal
sets: [0x10, 0x1f] and [0x18, 0x27] both get probes), known bits only if the intervals do not imply them, bit relations only if
the intervals and known bits do not imply them. A range also gets its one-sided
probes (one instruction, no scratch register), so the campaign scores both forms.

**Constants.** `#K` must be a Thumb-2 modified immediate (`thumb_imm`); otherwise
`cmn #-K` if that one is, for a subtraction `subw`/`addw` (0-4095), else
`movw`/`movt` into a scratch register. A mask is split into 8-bit windows, one probe
each, unless the mask and every pattern derived from it (the known ones of a mask,
the bits that must differ) are modified immediates: a subset of an encodable mask
need not be (0x00010101 of 0x01010101), every subset of an 8-bit window is.

**Benign sets.** Every active probe is assembled with GNU as and lifted to P-code
(Stage 1), and its benign set is enumerated by the solver over the union of the
point's passes: the observed flags of the probe's P-code applied to the registers'
terms, until no other value is satisfiable; a passive probe's set is the
enumeration of the recorded N:Z:C:V itself (a fault can leave any of the 16 values,
so it holds the check of the whole flags register). The set is complete by construction, whatever
the template intended, and often stricter than the template's condition (an upper
bound `cmp x, #hi` never overflows when x also has a lower bound). A probe whose set
holds every value its last instruction can produce detects nothing and is dropped.
The campaign evaluates probes in Python; each Python function is checked against
the probe's P-code on edge-case and random register values before use (a mismatch
stops Stage 3), and the templates are checked against Unicorn in the tests.

**Check.** When the benign set is exactly where some condition code holds (among
the values the last instruction can produce), the run-time check is one branch to a
fault handler on the inverse condition (`bhi`, `bne`, ...). Otherwise it needs
`mrs` and a lookup of the 16-bit benign mask; such a probe gets a second entry, its
branch form: the same instructions, with the template's condition as benign set
(`le` for an upper bound: `bgt` to the handler) if that holds on every benign
value, else the sound condition that holds on the fewest values (after
`cmp r0, #0` with r0 = 0: `eq`, so `bne` to the handler). Both are scored.

**Cost data** (for Stage 4; Stage 3 ignores cost): instructions and bytes, the
scratch registers used and whether they are dead after the point, the flags the
probe overwrites that are live after the point (they need saving), and the point's
executions: `executions` (passes over all symbolic paths together), `max_executions`
(the most passes of one path: the worst case of a call, for every valid input) and,
with the campaign, `golden_executions` (passes in the fault-free run of every campaign
input: mean, max and histogram per call). With several paths the sum over paths is not
a call's count: a point on a rare branch runs seldom, one before the branch on every
call. Every campaign also records a fingerprint of each input (its values: pointer
registers by the object, elements, object bytes, flags), so Stage 4 can tell how much
two campaigns overlap.

### Detection rule

A probe at point p detects a run if some pass through p gives register values (or,
for a passive probe, flags) for which the probe shows flags outside its benign set.
The campaign does not insert the probes: it records the registers and flags the
probes read at every pass and evaluates them, so the probes change nothing in the
run. With complete benign sets no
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
| `memory-data` | memory data corruption | a load reads wrong data (memory keeps the right value), or a store writes wrong data | loads and stores (each access separately; a loaded word that goes to pc is not faulted) | 8w + 2 per access of w bytes |
| `flag` | flag corruption | one flag the instruction writes is flipped | flag-setting instructions | 1 per written flag |

The 34 values are the 32 single-bit flips, all zeros and all ones. A model that
does not apply to the fault site is refused with the reason (computation of a
load: "a memory access is not a computation"; flag of `addw`: "the instruction
writes no flag"). Models Stage 3 does not implement are refused by name: pc /
control-flow corruption, instruction replacement (opcode corruption), memory address
corruption, multiple faults in one run. For the same reason a memory-data fault
never corrupts a word a load puts into pc (`pop {r4, pc}`: only the word for r4;
the targets say which register each word goes to), and a load whose every word goes
to pc (`pop {pc}`, `ldr pc, [r0]`) is refused; the slice of a memory-data fault is
seeded with exactly the registers of the faulted words (sp included). By default
the campaign uses the model that
matches Stage 1's: `data` → `reg-writeback`, `skip` → `skip`, `regs` → `reg-file`;
`--fault-models` lists others.

### Runs, effects and rates

- **Inputs.** Step 2 records which registers the site reads at each execution. If
  every execution reads exactly one input element (poly_tomsg at `0x32`: execution
  k reads `a[8k+1]`), the campaign sweeps that element: input t faults execution
  k_t, whose element takes the value v_t; the other elements are random. With K
  executions and V values there are K x V pairs (execution, value). If `--inputs`
  (default 4096) allows all of them, every execution is tested with every value
  (the **full grid**; `--inputs all` asks for it, up to 2^22 pairs). Otherwise the
  pairs are **sampled**: the values (the whole range if it has at most `--inputs`
  values, else a **stratified** sample: the boundaries - both ends and their
  neighbours, 0, ±1, the middle, powers of two and those minus one, of either sign -
  and one random value from each equal-width stratum of the rest) and the
  executions are assigned independently at random, every pair distinct, each
  execution floor or ceil(`--inputs` / K) times (all K of them as soon as
  `--inputs` >= K, also with fewer values than executions) and each value floor or
  ceil(`--inputs` / V) times: the V x K grid is cut into gcd(V, K) disjoint
  diagonals of lcm(V, K) pairs, consecutive inputs walk a diagonal through the
  values and the executions in step, and values, executions and the order of the
  diagonals are relabelled at random.
  A value is never tied to one execution: pairing sorted values with k = t mod K
  tested each execution with one residue class of the values only (values [0, 7],
  K = 4: execution 0 only with 0 and 4), and a two-valued element with 32
  executions only at executions 0 and 1. Each campaign reports its `coverage`:
  executions covered and inputs per execution, values covered, pairs covered. For
  poly_tomsg (K = 32, 3329 values, 106,528 pairs) the default is 4096 sampled pairs:
  every value at least once, every execution 128 times; with `--inputs 128`, 128
  values spread over [-1664, 1664] with its boundaries, 4 per execution.
  Otherwise, `--inputs N` random inputs (default 1000; elements uniform, a boundary
  value one time in eight), each faulting the execution of the site faulted least
  often so far among those its run has, ties broken at random (a random
  round-robin when every run executes the site equally often: 32 executions and 8
  inputs fault 8 different executions anywhere in 0-31; when the count varies, an
  execution only some inputs reach is taken whenever such an input comes and it is
  behind). The coverage then gives the executions observed (the most any run had),
  those faulted, and the inputs per execution over all observed ones, a never
  faulted one counting 0. An input whose run never executes the site is a
  fault-free input: its run is checked like every golden run (it returns, keeps the
  preserved state and the caller's frame, no probe flags it), counted, and not
  faulted. No range is ever listed whole: a uint32 range is sampled.
- **Runs.** Each input runs to just before the faulted execution. The state is
  saved: the registers and every mapped page. The golden run continues without the
  fault, and every faulty run restarts from the saved state. A write hook records
  every page a run's stores touch (memory outside the domain's objects and code
  pages included), and exactly those pages are restored before the next run
  (translations of a restored page are dropped, in case a stray store hit code). The
  golden run and every faulty run get what is left of the step budget
  (`--max-steps`) after the run to the saved state, so a whole run has one budget.
  The budget is checked before an instruction runs: the instruction it stops is
  neither observed nor faulted (what completed before it is kept), and the run is a
  hang. In a block run slot by slot, a slot whose condition fails does not run and
  needs no budget.
- **Reached, injected, activated.** Per faulty run: the faulted execution happened
  (reached); the fault was applied (injected: the NOP ran, the register or flag was
  written, the memory access happened); the architectural state right after the
  instruction differs from the golden run's (activated). That state is pc, r0-r12,
  sp, lr, N Z C V Q and GE, the IT state, and the bytes of every page either run
  wrote so far (memory outside the objects and code bytes included). Unicorn does
  not expose the IT state inside a block, so it is tracked from the IT instructions
  that ran (IT address, next slot). A flip is always activated; setting a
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
- **Rates**, per model, over the runs that reached the fault, from TP and FN
  (faulty runs detected or not) and FP and TN (runs with the right output flagged
  or not): **TPR** = TP / (TP + FN), **FPR** = FP / (FP + TN), **precision** =
  TP / (TP + FP), **accuracy** = (TP + TN) / all. The rates of all probes together
  are Stage 3's result (the most its probes reach); the same matrix and rates per
  probe, as if it were the only check, with its **unique TP** (faulty runs no other
  probe detects); TP and FP per fault value. A run cannot be detected without an
  activated fault (its records equal the golden run's); the campaign counts such
  runs and fails if there are any. The invariants stay those of fault-free runs: a
  faulty run with the right output does not widen them, since the same values can
  occur in runs whose output is wrong.
- **A built campaign does not change.** `campaign()` freezes each campaign: its runs
  become a tuple of `FaultRun` (themselves tuples), so no run can be replaced or
  changed in place. `summary()` is kept only for frozen runs, together with that
  very tuple and the counters it was computed from (a new tuple or a changed counter
  is a new summary; `invalidate()` drops it), and each call returns a copy. Runs held
  in a list are summed up again at every call. Stage 4 evaluates a candidate probe
  set with `rates(probes)` (or `faults.detection_rates(runs, probes)`): TP, FN, FP,
  TN and the rates if only those probes were inserted, computed from the runs each
  time; with every probe it equals the summary, with one probe its `per_probe` row.

### IT blocks in the concrete runs

Unicorn (QEMU) translates an IT block as a whole:
- it does not call the code hook for an instruction whose IT condition fails;
- it tests a slot's condition *before* calling that slot's hook, so a flag written
  from a hook after slot i comes too late for slot i+1;
- a stop requested inside a block (or a one-instruction run) takes effect only
  after it, and a pc written inside a block does not skip the instruction;
- register writes from a hook and code patches (with the translation cache
  dropped) do take effect inside a block;
- XPSR read in a hook shows N Z C V Q and GE, but not the IT bits.

Stage 3 therefore:
- records only points that have a probe (a point after an IT block whose probes
  were all dropped is not recorded), a point that follows an instruction when the
  next hook is called after it, and a point that follows an IT block when control leaves the block through
  its end (whether or not each slot ran; the symbolic side records the same
  passes); it evaluates no condition itself. When a fault skips the IT instruction,
  the slots run unconditionally as ordinary instructions, and the point is recorded
  when the last slot falls through to the block's end, as the hardware runs it
  (`movs r0, #0; cmp r0, #0; it ne; movne.w r0, #1`: the skip leaves r0 = 1 there);
- stops a run only outside IT blocks: for a fault site inside a block, the saved
  state is just before that block's IT instruction;
- runs that block **slot by slot** in every faulty run: each slot runs alone in a
  one-slot IT trampoline with the slot's condition (on a scratch page at
  `0x0e000000`), so it decodes and is predicated exactly as in the block, and the
  fault is applied between slots, before the next condition test. A skip simply
  does not run the slot (the IT state still advances). For every input, a
  fault-free slot-by-slot run must reproduce the native golden run (records, end,
  registers, outputs), or Stage 3 stops. The state right after a slot carries the
  program's next pc (the next slot, the block's end, or a branch target), not the
  trampoline's, so a skip that changes nothing is not activated. Slots whose meaning depends on their
  address (a literal load, `adr`, an immediate branch: their P-code differs when
  lifted at another address) cannot run elsewhere, so a site in such a block is
  refused;
- tracks the IT state for the post state itself.

`probe_unicorn()` checks the properties above that Stage 3 relies on when the
campaign starts, and stops with an error if one does not hold.

## 2. Input

```
python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O3.dis --fault 0x32 --noalias --json s1.json
python -m fault_prop.stage2 s1.json --json s2.json
python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json --json s3.json
python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json \
    --fault-models skip,reg-writeback --json s3.json
```

| Option | Meaning |
| --- | --- |
| `--domain FILE` | the valid inputs, outputs and preserved state (required) |
| `--entry ADDR` | the function entry (default: Stage 2's first entry point) |
| `--json PATH` | result for Stage 4 |
| `--no-campaign` | invariants and probes only (no Unicorn runs; Unicorn need not be installed); the fault models are still checked against the fault sites |
| `--fault-models M,...` | fault models of the campaign (default: the one matching Stage 1's); each at most once |
| `--fault-regs R,...` | registers of `reg-file` (default: Stage 1's `--regs`); each at most once (a repeated register would run its faults twice and count them once) |
| `--inputs N\|all` | campaign inputs: for a swept element, (execution, value) pairs (default: the full grid if it has at most 4096 pairs, else 4096 sampled pairs; `all`: the full grid); else random inputs (default 1000). However it is given: at most 2^22 inputs per campaign, and at most 2^22 faulty runs (inputs x the fault values of all models) per site and over all fault sites together, checked before the first campaign runs: every run is kept for the detection matrix (about 160 bytes each); the JSON writes the runs in batches |
| `--max-steps N` | instructions a concrete run may take before it counts as a hang (default 200000) |
| `--samples N` | valid inputs drawn to propose relations (default 32) |
| `--timeout MS` | solver time per query, for every solver of Stage 3 (default 30000): the domain check, the symbolic execution (an undecided branch or frame-pointer query stops the analysis), the samples, the invariants and the benign sets (a timeout there widens what it concerns, soundly, and makes the analysis not complete) |
| `--tool-dir DIR` | directory of arm-none-eabi-as/ld/objdump (the probes are assembled) |
| `--probe-mode M` | which probes to build (see Output-sensitive bits): `original` (every bit of every candidate register and every flag), `projected` (only the bits and flags that can still reach the function's outputs), `combined` (default: both sets, each probe tagged with its set, the campaign giving each set's rates too) |
| `--seed N` | random seed of the analysis (the samples that propose relations) and, unless `--campaign-seed` is given, of the campaign (default 11) |
| `--campaign-seed N` | random seed of the campaign alone (inputs, fault executions): the same invariants and probes with other runs, e.g. an independent test set for Stage 4 (`--validate`); default `--seed` |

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
  "preserve": {"objects": ["a"]},
  "call_stack_args": 0
}
```

- `objects`: the buffers the function reads or writes. They are disjoint, aligned,
  and lie inside one of the `memory` regions; where exactly is left open (the
  placement is symbolic too, so invariants of pointers cover every placement).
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
  listing or the pages at `0x0f000000` (the concrete runs' return address) and
  `0x0e000000` (their IT-slot trampolines).
- `flags`: NZCV at entry, `"any"` or a number 0-15.
- `call_stack_args` (default 0): 4-byte words an external callee receives on the
  stack at sp (0-64). They become unknown at every external call.
- `outputs` (needed by the campaign): the objects and registers the caller gets.
- `preserve`: objects and registers that must not change; `registers` defaults to
  the AAPCS callee-saved r4-r11 and sp (minus any output). The caller's frame is
  always preserved. The golden run must leave them unchanged, or the campaign
  stops. Objects in neither list are scratch.

Unknown keys, wrong types and values out of range are errors that name the field.
A domain whose objects and stack cannot all be placed is refused.

The domain decides the invariants: the same code has tighter ones on a smaller
domain. It should be the real precondition of the function, with its
justification in `description`. A domain that is too wide gives invariants that
are too loose (faults that land on a value some *invalid* input would give go
undetected); one that is too narrow gives false alarms on valid inputs.

## 3. Output

### Report

The symbolic run (paths, instructions, passes through the points, how each path
ended); how many registers were narrowed to their output-sensitive bits (and how
many by an exact mask), at how many flag-writing points a flag can reach the outputs,
and the probe mode with the size of each set; the invariants of every
candidate register (signed and unsigned interval, known bits the intervals do not
imply, free bits, relations; "not tight" after a solver timeout), and under a register
whose output-sensitive bits are fewer, its mask and the invariant of its field; every probe (its set: `orig`, `proj` or `both`; the invariant it checks, its
instructions, observed
flags, benign set, check, bytes, scratch registers, flags it must save); and per
fault site and model: targets, inputs, fault values, reached / injected / activated
runs, fault-free runs checked and flagged by a probe (must be 0; a run several
probes flag counts once), faulty runs and runs with the
right output, the effects with their detections, TP FN FP TN, TPR, FPR, precision
and accuracy of all probes together (in the combined mode also TPR and FPR of each
set alone), a table per fault value (runs, activated,
faulty, TP, FP) and a table per detecting probe (TP, FN, FP, TN, TPR, FPR,
precision, unique TP).

### JSON (`--json`)

| Key | Content |
| --- | --- |
| `domain` | the parsed domain (with `outputs`, `preserve` and `call_stack_args`) and its file |
| `settings` | what the result depends on: `seed` (the campaign's), `analysis_seed` (`--seed`), `sample_seed`, `samples`, `timeout_ms`, `campaign`, `inputs`, `fault_models`, `fault_regs`, `max_steps`, `planned_runs` (faulty runs of all campaigns, checked before they run), `probe_mode`, `output_bits` (the output-sensitive bits were computed: not the original mode, and the domain has outputs) |
| `entry` | the entry address |
| `points` | per probe point: `key` (the instruction it follows), `text`, `insns` (candidate instructions it covers), `regs`, `flags` (a passive probe), `it` (IT instruction, for a point after a block), `faults` ("fault model"), `site`, `executions` (passes over all symbolic paths), `max_executions` (most passes of one path: a call's worst case), `golden_executions` (with the campaign: passes per fault-free run over every input, `runs`, `total`, `mean`, `max`, `histogram` {passes: runs}; null for a point without probes), `free_regs`, `live_flags`, `output_bits` (per register r0-r12, sp, lr, the mask of its bits that can reach the outputs; every candidate register in full when not computed), `output_flags` |
| `invariants` | per point and register: `signed`, `unsigned`, `known_mask`, `known_value`, `implied_mask` (known bits the intervals imply), `bit_relations` (`[i, j, equal]`), `relations` (`other`, `sign`, `shift`, `const`, `text`: x = const + sign (other << shift)), `values`, `free_bits`, `slack`, `tight`, `bounds_complete`, `bits_complete`, `relations_complete`, `diversification_complete`, `unknown_inputs` (depends on an external call's result or an unknown load, by provenance; each register's terms are walked on their own), `samples`, `output_mask`, `projection` (null, or what a projected probe checks: `mode` (`field` or `exact`), `mask` (the bits kept), `lo`, `width`, `expr`, and its invariant with the same keys) |
| `probes` | per probe: `id`, `point`, `kind` (`flags`: passive), `reg`, `other`, `what` (the invariant), `lines` (instructions), `observe`, `reads`, `benign` (N:Z:C:V values, unobserved bits 0), `benign_text`, `benign_mask` (16-bit: bit v set iff v is benign whatever the unobserved bits), `possible`, `check` (`b<cond>` or `lookup`), `bytes`, `instructions`, `scratch`, `scratch_free`, `writes_flags`, `live_flags`, `executions`, `possible_complete`, `family` (`original`, `projected` or `both`) |
| `dropped_probes` | probes not kept, with the reason (also: output-sensitive probes not built because nothing of a register or no flag can reach the outputs, or the projected value takes every value) |
| `unobserved` | site and slice instructions no probe can follow: `addr`, `text`, `reason`, `faults` |
| `symbolic` | paths, instructions, passes, branch, invariant and probe queries, time, notes, ends |
| `campaigns` | one per fault site and model: `site`, `fault` (Stage 2's label), `model`, `model_name`, `targets`, `anchor` (IT instruction, for a site in an IT block), fault values, how the inputs were chosen, `coverage` (`mode` full / sampled: `executions`, `executions_covered`, `per_execution_min`, `per_execution_max`, `values`, `values_covered`, `pairs`, `pairs_covered`; random: `executions_observed`, `executions_covered`, `per_execution_min`, `per_execution_max` over all observed executions), `golden_runs` (inputs faulted),
`inputs_without_site` (fault-free inputs, not faulted), `golden_checked` (fault-free
runs checked: every input), `golden_executions` (per probe point: {passes: fault-free
runs}), `input_fingerprints` (per input t: 16 hex digits of its values), `golden_flagged_runs` (fault-free runs some probe flags,
each counted once), golden runs a probe flagged (`golden_outside` examples, `golden_violated` all; must be empty), `faulty_effects`, `summary` (attempted, injected, activated, faulty, correct_output, `tp`, `fn`, `fp`, `tn`, `tpr`, `fpr`, `precision`, `accuracy`, `effects`, per fault value, per probe (every probe, also one that flags no run): `tp`, `fn`, `fp`, `tn`, `tpr`, `fpr`, `precision`, `accuracy`, `unique_tp`; in the combined mode `by_family`: the same rates for each set alone), `runs`: one row per faulty run `[t, k, operand, fault, reached, injected, activated, effect, faulty, detected_by]` |
| `golden_flagged` | probes some fault-free run flagged (must be empty) |
| `ok` | no fault-free run flagged, no detection without an activated fault |
| `analysis_complete`, `completeness`, `incomplete` | whether every solver search finished: the conjunction of `completeness` (`bounds`, `bits`, `relations`, `diversification`, `possible_flags`, `benign_flags`); `incomplete` lists the parts that did not. What is kept is sound either way; `ok` can be true with `analysis_complete` false |
| `notes` | the analysis notes (also printed), e.g. a site not reachable from the entry |

`runs` is the detection matrix for Stage 4: row r is detected by probe p iff p is
in its `detected_by`; rows with `faulty` = 1 are the positives to detect, rows with
`faulty` = 0 the negatives on which a detection is a false alarm.

Exit code 0: done and `ok`; 1: a fault-free run was flagged (an invariant does not
hold concretely); 2: error (input, domain, a fault model that does not apply, or a
program Stage 3 cannot handle completely).

## 4. Results

**poly_tomsg -O3**, fault `0x32` (`addw lr, lr, #1665`, the +1665 of coefficient
8k+1), Barrett-reduced input, output `msg`, `a` preserved
(`examples/poly_tomsg/`): 13 candidate points, 32 passes each, 7 `strb` unobserved;
only bits 0-28 of lr at the site reach the message, so every register is narrowed to
its output-sensitive field and no flag of the chain is read; 710 solver queries for
the invariants, 689 for the benign sets of 144 probes (93 original, 51
output-sensitive), 27 s. Campaign over 4096 (execution, value) pairs of the 32 x
3329 (every value, every execution 128 times), no fault-free run flagged:

| Model | Probe set | Runs | Faulty | TP | FN | FP | TN | TPR | FPR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| instruction skip | original | 4096 | 2051 | 2051 | 0 | 2045 | 0 | **100.00 %** | 100.00 % |
| instruction skip | output-sensitive | 4096 | 2051 | 2051 | 0 | 2045 | 0 | **100.00 %** | 100.00 % |
| register write-back corruption | original | 139,264 | 47,768 | 42,072 | 5696 | 49,920 | 41,576 | **88.08 %** | 54.56 % |
| register write-back corruption | output-sensitive | 139,264 | 47,768 | 42,072 | 5696 | 37,632 | 53,864 | **88.08 %** | 41.13 % |

All probes together detect what the original set detects. The output-sensitive set
has the same TPR without the 12,288 false alarms of flips of lr's bits 29-31, which
never change the message. Two probes at the site make all the detection in either
set: the range (`lr in [-1663, 4993]`, or `(lr << 3) in [-13304, 39944]`) and the
parity (a skip leaves `lr = 2a`, even). The undetected faulty runs keep `lr` odd and
in range, as a valid coefficient could; the output-sensitive set's false alarms are
corruptions the rounding absorbs (flip of bit 0, `lr = 0`, many flips of bits 8-28),
which change bits the message does depend on, for other values.

**decompose -O3** (ML-DSA, `examples/decompose/`), fault `0x6` (`a1 * 1025`), a in
[0, Q-1]: 10 candidate points, 86 probes (75 original, 46 output-sensitive, 35 of
them in both), 3 s; 4 registers narrowed to their output-sensitive field (`a1 *
1025` to bits 0-25, its sum to bits 22-25, `-1023 a1` to bits 0-22, r12 to its
sign), no flag read. The solver finds the routine's contract (a1 in [0, 15], a0 in
[-GAMMA2, GAMMA2], the correction mask 0 or Q). Campaign over 1000 random inputs: TPR
100.00 % for every model and either set; FPR for write-back and computation
corruption 22.37 % (original) and 0.27 % (output-sensitive), for skip 51.39 % and 0 %
(the caller's stale flags a skip leaves are read by nothing). The range of the output
a0 alone, in both sets, detects every faulty run with no false alarm. The
output-sensitive set's 72 false alarms are `r3 = 0xffffffff` at the site: the field is
out of range, but for those inputs the sum's bits 22-25 still give the right a1.

## 5. Limitations

- **Relative to the domain.** The invariants hold for the inputs the domain
  describes and the assumptions above (AAPCS calls, the stack frame, lr). Inputs
  outside the domain may break them (false alarms); a domain wider than the real one
  hides faults.
- **Literal pools.** Stage 1 keeps no data words of the listing, so the value of a
  pc-relative load from a literal pool is not known and Stage 3 stops. Code
  compiled with `-mslow-flash-data` or `-mpure-code` takes its constants from
  `movw`/`movt` instead (the decompose example is built so).
- **One function, its listing.** The entry is one function; calls to code outside
  the listing are summarised (r0-r3, r12, the flags, every object, the stack below
  sp and the stack arguments become unknown values). A branch or tail call outside
  the listing stops Stage 3, as does a call that can reach the caller's frame.
- **IT blocks.** A probe for an instruction inside an IT block goes after the block
  and checks the value there. A fault site in an IT block whose slots include a
  literal load, `adr` or an immediate branch is refused (the slot-by-slot run cannot
  execute those elsewhere).
- **Input-dependent loops** are explored path by path, up to `max_paths` (64) and
  `max_steps` per path; beyond that Stage 3 stops.
- **One invariant per point and register, over every pass.** A probe executes at
  every pass through its point and checks the union of the passes. Invariants per
  pass (the k-th iteration) can be tighter, at the cost of a counter; they are not
  computed. Relations involve two registers at the same pass; a value a fault
  overwrites before the next point (poly_tomsg's `addw lr, lr, #1665` replaces
  `2a`) cannot be related to anything.
- **Invariant families.** Intervals, known bits, bit pairs, and `x = c ± (y << k)`;
  other relations (products, sums of three registers, memory contents) are not
  searched. A fault whose effect stays in memory is seen only where the slice loads
  it again; a store itself is not a probe point.
- **The campaign is a sample.** One fault per run, at one execution of the site,
  with the values listed per model; the models are ISA-level descriptions of a
  glitch, not measured fault behaviour. Computation corruption sets N and Z from
  the wrong result and keeps C and V as computed. Effects are judged on this
  function's outputs and preserved state.
- **Not implemented:** pc / control-flow corruption, instruction replacement,
  memory address corruption, several faults in one run, faults at an execution
  skipped by its IT condition (only executed instructions are faulted).
- **Output-sensitive bits are per bit, not per value.** A corruption in bits the
  output depends on is checked even when, for the value at hand, the rounding or a
  later mask absorbs it (poly_tomsg's flip of lr's bit 0): such false alarms remain.
  The analysis is static and conservative: every stored bit counts, a call or an
  unknown jump demands everything. A projected value keeps only the kept bits'
  invariant families (intervals, known bits, bit relations of the projected value): a
  mask with holes gives `x & mask`, whose interval need not describe the set of
  allowed values as closely as an exact projection of the register's invariant.
- **Inserted probes are not run.** The campaign evaluates probes on recorded
  registers; the cost of inserting them (scratch registers, saving live flags, the
  branch or lookup) and their effect on the glitch are left to Stage 4 and the
  hardware.
