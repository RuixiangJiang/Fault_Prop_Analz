# poly_tomsg (ML-KEM-512)

`poly_tomsg` converts a polynomial into the 32-byte message: each coefficient is
compressed to one bit. The listings are `arm-none-eabi-objdump -d` output of the
function compiled with arm-none-eabi-gcc for Thumb-2 at `-O0` and `-O3`.

| file | fault site | instruction |
|---|---|---|
| `poly_tomsg_O0.dis` | `0x2a` | `ldrsh.w r3, [r3, r2, lsl #1]` (loads a coefficient) |
| `poly_tomsg_O3.dis` | `0xe`  | `ldrsh.w r3, [r1]` (loads a coefficient) |

Commands, from the repository root:

```
python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O0.dis --fault 0x2a --noalias
python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O3.dis --fault 0xe --noalias --json o3.json
python -m fault_prop.stage1.validate examples/poly_tomsg/poly_tomsg_O0.dis --fault 0x2a --noalias --trials 100
```

Results (data fault on the load; Dec 2026):

| build | alias model | affected | S1 by propagation | S1 by observation | concrete check (100 trials) |
|---|---|---|---|---|---|
| -O0 | `--noalias` | 29 of 76 | 15 | 12 | 29 observed, PASS |
| -O0 | conservative | 62 of 76 | 26 | 23 | 29 observed, PASS |
| -O3 | `--noalias` | 21 of 87 | 13 | 11 | 21 observed, PASS |
| -O3 | conservative | 86 of 87 | 66 | 57 | 21 observed, PASS |

`--noalias` assumes the two pointer arguments (`msg` in r0, `a` in r1) point to
separate buffers. Without it, the stores through r0 may overwrite the saved return
address on the stack, so at -O3 the final `pop {r4, pc}` may jump anywhere and
almost every instruction counts as affected.


## Stage 3: invariant probes and detection (-O3, fault `0x32`)

Fault site `0x32: f20e 6e81  addw lr, lr, #1665`: the `+ 1665` of coefficient 8k+1
in `t = ((a << 1) + 1665) * 80635 >> 28`.

```
python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O3.dis --fault 0x32 --noalias --json s1.json
python -m fault_prop.stage2 s1.json --json s2.json
python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json \
    --fault-models skip,reg-writeback --json s3.json
```

**Domain** (`domain.json`). In the Kyber reference decryption (`indcpa_dec`),
`poly_tomsg` gets the output of `poly_reduce`, so every coefficient is a
Barrett-reduced centered representative. `barrett_reduce` maps every int16 to
exactly the 3329 values [-1664, 1664] (checked over all 65536 inputs). `msg` (32
bytes) and `a` (512 bytes) are disjoint buffers anywhere in SRAM, the stack has 64
bytes below sp, the flags at entry are any value. The caller gets `msg` (the output);
`a`, the callee-saved registers and the caller's frame must stay unchanged.

**Candidates and invariants.** The site and the 12 register-writing instructions
of its slices (skip and write-back: the rest of coefficient 8k+1's computation, and
the `orr`s that collect the message byte) are the 13 candidate points; the 7 `strb`
of the slice write only memory and are listed as unobserved. One path, 2597
instructions, 32 passes through each point. Renamed, the 32 passes of a point are
one computation on one coefficient, so the solver works on one representative:
710 queries for the invariants (of the registers and of their output-sensitive
parts), 689 for the benign sets of 144 probes (27 s): the original set of 93
(whole registers and every flag; the 12 points after the site set flags, so each has
a passive probe) and the output-sensitive set of 51. Nothing reads the chain's flags
(the loop's `cmp` sets its own), so the output-sensitive set has no passive probe.
Every invariant is tight and follows from the code by hand
(`tests/stage3/test_stage3.py`, `POLY_O3`): with a in [-1664, 1664],
`lr = 2a + 1665` lies in [-1663, 4993] and is odd, and the chain multiplies it by 63,
16127 and 80635 without overflow. Its signed range holds 0 but no value is 0 (lr is
odd), so the unsigned range excludes it: from the smallest non-negative value (1,
at a = -832) to the largest negative one (-1, at a = -833), times the chain's
constants.

| point | instruction | reg | signed | unsigned | known bits | relations |
|---|---|---|---|---|---|---|
| `0x0032` | `addw lr, lr, #1665` | lr | [-1663, 4993] | [0x1, 0xffffffff] | bits 0x1 = 0x1 | - |
| `0x0036` | `rsbs r4, lr, lr, lsl #6` | r4 | [-104769, 314559] | [0x3f, 0xffffffc1] | bits 0x1 = 0x1 | - |
| `0x003a` | `rsbs lr, lr, r4, lsl #8` | lr | [-26819201, 80522111] | [0x3eff, 0xffffc101] | bits 0x1 = 0x1 | - |
| `0x003e` | `adds.w lr, lr, lr, lsl #2` | lr | [-134096005, 402610555] | [0x13afb, 0xfffec505] | bits 0x1 = 0x1 | - |
| `0x0042` | `movs.w lr, lr, lsr #27` | lr | [0, 31] | [0x0, 0x1f] | - | bit 3 = bit 2; bit 4 = bit 3 |
| `0x0046` | `ands.w lr, lr, #2` | lr | [0, 2] | [0x0, 0x2] | bits 0x1 = 0x0 | - |
| `0x004a` | `orrs.w r3, r3, lr` | r3 | [0, 3] | [0x0, 0x3] | - | - |
| `0x0070` | `orrs.w r3, r3, lr` | r3 | [0, 7] | [0x0, 0x7] | - | - |
| `0x0096` | `orrs.w r3, r3, lr` | r3 | [0, 15] | [0x0, 0xf] | - | - |
| `0x00bc` | `orrs.w r3, r3, lr` | r3 | [0, 31] | [0x0, 0x1f] | - | - |
| `0x00e4` | `orrs.w r3, r3, lr` | r3 | [0, 63] | [0x0, 0x3f] | - | - |
| `0x010a` | `orrs.w r3, r3, lr` | r3 | [0, 127] | [0x0, 0x7f] | - | - |
| `0x012c` | `orrs.w r3, r3, lr, lsl #7` | r3 | [0, 2047] | [0x0, 0x7ff] | - | bit 9 = bit 8; bit 10 = bit 9 |

After `lsr #27`, lr is 0, 1, 2 (a >= 0) or 31 (a < 0): bits 2-4 are equal. The last
`orr` adds 0, 1 or 15 shifted by 7: bits 8-10 are equal.

**Output-sensitive bits.** The message bit is `t = (80635 lr0 >> 28) & 1`, bit 28 of
the product: `lsr #27` and `and #2` keep only that bit, and the product's low 29 bits
need only the low 29 bits of its factors (carries go up). So right after the site
only bits 0-28 of lr can change the message, after `adds.w ... lsl #2` only bit 28,
after the `orr`s the byte `strb` writes; no flag of the chain is read. Each register
is checked on that field alone, moved to the top of a scratch register; the field's
own invariant, by hand (`POLY_O3_OUT`):

| point | reg | output bits | field | signed | unsigned | known bits | relations |
|---|---|---|---|---|---|---|---|
| `0x0032` | lr | 0x1fffffff | `(lr << 3)` | [-13304, 39944] | [0x8, 0xfffffff8] | bits 0x8 = 0x8 | - |
| `0x0036` | r4 | 0x1fffff | `(r4 << 11)` | [-214566912, 644216832] | [0x1f800, 0xfffe0800] | bits 0x800 = 0x800 | - |
| `0x003a` | lr | 0x1fffffff | `(lr << 3)` | [-214553608, 644176888] | [0x1f7f8, 0xfffe0808] | bits 0x8 = 0x8 | - |
| `0x003e` | lr | 0x10000000 | `((lr >> 28) << 31)` | [-2147483648, 0] | [0x0, 0x80000000] | - | - |
| `0x0042` | lr | 0x2 | `((lr >> 1) << 31)` | [-2147483648, 0] | [0x0, 0x80000000] | - | - |
| `0x0046` | lr | 0xff | `(lr << 24)` | [0, 33554432] | [0x0, 0x2000000] | bits 0x1000000 = 0x0 | - |
| `0x004a` | r3 | 0xff | `(r3 << 24)` | [0, 50331648] | [0x0, 0x3000000] | - | - |
| `0x0070` | r3 | 0xff | `(r3 << 24)` | [0, 117440512] | [0x0, 0x7000000] | - | - |
| `0x0096` | r3 | 0xff | `(r3 << 24)` | [0, 251658240] | [0x0, 0xf000000] | - | - |
| `0x00bc` | r3 | 0xff | `(r3 << 24)` | [0, 520093696] | [0x0, 0x1f000000] | - | - |
| `0x00e4` | r3 | 0xff | `(r3 << 24)` | [0, 1056964608] | [0x0, 0x3f000000] | - | - |
| `0x010a` | r3 | 0xff | `(r3 << 24)` | [0, 2130706432] | [0x0, 0x7f000000] | - | - |
| `0x012c` | r3 | 0xff | `(r3 << 24)` | [-2147483648, 2130706432] | [0x0, 0xff000000] | - | - |

lr0 << 3 = 8 lr0 does not overflow, so the site's field is lr's range times 8, odd
(bit 3). The single bits at `0x3e` and `0x42` take both values, and at `0x12c` the
byte takes every value: those get no probe (the bit relations of `0x42` and `0x12c`
concern bits the message does not read).

**Probes** at the site (all 144 are in the report and the JSON, each with its set).
The original set checks lr whole: `lr in [-1663, 4993]` as `addw r4, lr, #0x67f` ;
`cmp r4, #0x1a00` (bhi), `lr >= -1663`, `lr <= 4993` (lookup and bgt forms),
`lr >= 0x1` unsigned (`cmp lr, #1`), `lr bit 0 = 1` (`tst lr, #1`, beq). The
output-sensitive set checks bits 0-28:

| probe | instructions | flags | benign | check |
|---|---|---|---|---|
| `(lr << 3) in [-13304, 39944]` | `lsl.w r12, lr, #3` ; `movw r4, #0xcc08` ; `movt r4, #0xffff` ; `sub.w r4, r12, r4` ; `cmp r4, #0xd000` | C Z | `cz` `CZ` | `bhi` |
| `(lr << 3) >= -13304` | `lsl.w r12, lr, #3` ; `movw r4, #0xcc08` ; `movt r4, #0xffff` ; `cmp r12, r4` | N V | `nv` | `bmi` |
| `(lr << 3) <= 39944` | `lsl.w r12, lr, #3` ; `movw r4, #0x9c08` ; `cmp r12, r4` | N Z V | `nZv` `Nzv` | lookup |
| `(lr << 3) <= 39944` (bgt form) | the same | N Z V | `nzV` `nZv` `Nzv` | `bgt` |
| `(lr << 3) >= 0x8` unsigned | `lsl.w r4, lr, #3` ; `cmp r4, #8` | C | `C` | `bcc` |
| `(lr << 3) bit 3 = 1` | `lsl.w r4, lr, #3` ; `tst r4, #8` | Z | `z` | `beq` |

`addw` sets no flags, so the site has no passive probe anyway. r4 is dead after
`0x32`; r12 (the loop's end pointer) is not, so a probe with two scratch registers
must save it (Stage 4's cost). The field costs one `lsl.w`, and the range's constants
times 8 need `movw`/`movt` (20 bytes instead of 8).

**Campaign**: each input faults one execution k of `0x32`, whose coefficient
`a[8k+1]` takes the value v; the other coefficients are random. The 32 executions x
3329 values make 106,528 pairs (k, v); the default 4096 inputs are 4096 distinct
pairs with values and executions assigned independently at random: every value at
least once (767 twice), every execution exactly 128 times (`coverage` in the report
and the JSON; `--inputs all` runs the whole grid). Every run reached the site and was injected; no fault-free run was
flagged by any probe; every faulty run returned with a wrong `msg` (no crash,
hang, exit error or side effect). Only the output decides: a run whose `msg` is
right counts as fault-free, and flagging it is a false alarm.

| model | probe set | runs | faulty | right output | TP | FN | FP | TN | TPR | FPR | precision | accuracy |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| instruction skip | original | 4096 | 2051 | 2045 | 2051 | 0 | 2045 | 0 | **100.00 %** | 100.00 % | 50.07 % | 50.07 % |
| instruction skip | output-sensitive | 4096 | 2051 | 2045 | 2051 | 0 | 2045 | 0 | **100.00 %** | 100.00 % | 50.07 % | 50.07 % |
| register write-back corruption | original | 139,264 | 47,768 | 91,496 | 42,072 | 5696 | 49,920 | 41,576 | **88.08 %** | 54.56 % | 45.73 % | 60.06 % |
| register write-back corruption | output-sensitive | 139,264 | 47,768 | 91,496 | 42,072 | 5696 | 37,632 | 53,864 | **88.08 %** | 41.13 % | 52.79 % | 68.89 % |

All 144 probes together detect what the original set detects. The output-sensitive
set detects the same faulty runs with 12,288 fewer false alarms: the flips of bits
29-31, which the message never reads. `addw` sets no flags, so computation
corruption gives the same runs as write-back corruption. Every write-back run was
activated but one (`lr = 0xffffffff` when it already is, a = -833).

A skip leaves `lr = 2a`: even, so the parity flags every skip; half of them do not
change the message bit (`2a` and `2a + 1665` round to the same bit), hence the FPR of
100 %. Bit 0 does reach the message (for other values), so the output-sensitive bits
cannot tell those apart.

Register write-back corruption, per fault value (4096 runs each; TP and FP of the
output-sensitive set, the same as the original set's but for bits 29-31):

| fault value | faulty | TP | FP |
|---|---|---|---|
| flip bit 0 | 0 | 0 | 4096 |
| flip bit 1-7 | 2-3 each | 0 | 1 each (154 for bit 7) |
| flip bit 8-10 | 317-961 | 0 | 149-784 |
| flip bit 11, 12 | 1399, 3625 | 458, 2531 | 1107, 471 |
| flip bit 13-28 | 245-4096 each | all | 0-3851 |
| flip bit 29-31 | 0 | 0 | 0 (original set: 4096 each) |
| set 0 | 2047 | 2047 | 2049 |
| set 0xffffffff | 2049 | 0 | 0 |

The 5696 undetected faulty runs are flips of bits 1-12 that keep `lr` odd and inside
[-1663, 4993], and `lr = -1` (odd, inside the range): values some valid coefficient
also gives at this point. No probe downstream sees more: the chain after the site
only multiplies `lr` by constants, so its invariants are those of `lr`. Telling
these runs apart needs a relation between `lr` and the coefficient, which the
`addw` overwrites. The output-sensitive set's false alarms are corruptions the
rounding absorbs for the value at hand: flipping bit 0 (`lr` even, 4096 runs) never
changes `t = (lr * 80635 >> 28) & 1`, nor does `lr = 0` for half the values, nor many
flips of bits 8-28; those bits do reach the message for other values. Bits 29-31 never
do, and only the original set checks them.

Each output-sensitive probe as the only check, the best ones for write-back
corruption (the original `lr in [-1663, 4993]` alone: TP 40,025, FP 43,776):

| probe | check | TP | FN | FP | TN | TPR | FPR | precision |
|---|---|---|---|---|---|---|---|---|
| `0x32 (lr << 3) in [-13304, 39944]` | `bhi` | 40,025 | 7743 | 31,488 | 60,008 | 83.79 % | 34.41 % | 55.97 % |
| `0x32 (lr << 3) <= 39944` | lookup | 29,680 | 18,088 | 23,845 | 67,651 | 62.13 % | 26.06 % | 55.45 % |
| `0x32 (lr << 3) <= 39944` (bgt form) | `bgt` | 26,606 | 21,162 | 23,845 | 67,651 | 55.70 % | 26.06 % | 52.74 % |
| `0x3a (lr << 3) in [-214553608, 644176888]` | `bhi` | 24,350 | 23,418 | 9805 | 81,691 | 50.98 % | 10.72 % | 71.29 % |
| `0x3a (lr << 3) >= -214553608` | `bmi` | 19,626 | 28,142 | 6107 | 85,389 | 41.09 % | 6.67 % | 76.27 % |
| `0x36 (r4 << 11) in [-214566912, 644216832]` | `bhi` | 15,883 | 31,885 | 8271 | 83,225 | 33.25 % | 9.04 % | 65.76 % |
| `0x32 (lr << 3) >= 0x8` unsigned | `bcc` | 2047 | 45,721 | 2050 | 89,446 | 4.29 % | 2.24 % | 49.96 % |
| `0x32 (lr << 3) bit 3 = 1` | `beq` | 2047 | 45,721 | 6145 | 85,351 | 4.29 % | 6.72 % | 24.99 % |

The range at the site and the parity together reach the full 88.08 %: they are the
whole detection here; the unsigned range adds no detected run (the only value it
excludes beyond the signed one is `lr = 0`, which is even). Downstream the fields are
narrower than lr's (r4 keeps bits 0-20 of 63 lr0, the product its low 29 bits), so
their ranges see fewer of the site's corruptions, but with fewer false alarms: a
flip that leaves their field in range changes the message bit less often.

## Stage 4: probes and rule (-O3, fault `0x32`)

```
python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json \
    --fault-models skip,reg-writeback --json s3.json
python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json \
    --fault-models skip,reg-writeback --campaign-seed 12 --json s3_test.json
python -m fault_prop.stage4 s3.json --validate s3_test.json                 # strict
python -m fault_prop.stage4 s3.json --validate s3_test.json --eps 0.01
python -m fault_prop.stage4 s3.json --validate s3_test.json --mode balanced
```

The 144 probes give 42 distinct columns (82 flag no run; the parity `lr bit 0 = 1`
at the site has six downstream copies that flag the same runs) and 89 observation
patterns. Each choice is optimal (HiGHS, every stage proved; under a second per
choice); the test campaign (`--campaign-seed 12`: other coefficient values and
executions, the same probes; none of its 4096 inputs is one of the first campaign's)
was not seen by it. Cost: estimated instructions per call, the decision code's 12
included (every point passes 32 times in every call, so the average over the
fault-free runs and the worst case agree), and bytes
(`src/fault_prop/stage4/README.md`).

| choice | rule | probes | instr. / call | bytes | skip TPR / FPR (test) | write-back TPR / FPR (test) |
|---|---|---|---|---|---|---|
| Stage 3: every probe | or | 144 | 21,696 | 2568 | 100 / 100 (100 / 100) | 88.08 / 54.56 (88.13 / 54.55) |
| strict, or (= monotone) | or | 2 | 320 | 40 | 100 / 100 (100 / 100) | 88.08 / 41.13 (88.13 / 41.11) |
| strict, arbitrary (default) | whitelist | 11 | 2028 | 758 | 100 / 100 (100 / 100) | 88.08 / 35.63 (88.13 / 35.58) |
| strict, arbitrary, `--eps 0.01` | whitelist | 6 | 1004 | 364 | 100 / 100 (100 / 100) | 88.08 / 37.62 (88.13 / 37.57) |
| balanced (0.1 %), arbitrary | whitelist | 11 | 2028 | 766 | 99.95 / 50.07 (99.95 / 49.73) | 88.08 / 35.63 (88.13 / 35.58) |
| relaxed (1 %), arbitrary | whitelist | 12 | 2380 | 924 | 99.95 / 50.07 (99.95 / 49.73) | 87.56 / 29.45 (87.63 / 29.38) |

- The or rule keeps two probes at the site: the parity (`tst lr, #1`, every skip
  leaves lr even) and the output-sensitive range `(lr << 3) in [-13304, 39944]`; with
  1/68 of the cost it has the output-sensitive set's FPR. The cheapest or rule that only
  keeps the TPR (FPR ignored: the parity and the whole-register range, 160
  instructions) has Stage 3's 54.56 %: the FPR objective changes the choice.
- Monotone rules gain nothing over or here: below 41.13 % at full TPR, every rule
  silences some pattern in which more probes fired than in an alarming one. The
  whitelist (11 probes) reaches the exact bound of the Combined set, 35.63 %; with 1
  percentage point of mean FPR allowed (`--eps 0.01`: 2 points of write-back FPR, the
  skip FPR being fixed) it needs 6 probes and half the cost.
- Skips: 1023 runs with the right output show exactly the pattern of 2050 faulty skips
  (only the parity copies fire), and 1021 the pattern of one faulty skip; keeping every
  faulty skip alarms on all of them. Dropping that one (balanced) halves the skip FPR.
- On the test campaign every strict choice keeps the TPR of all 144 probes (88.13 %,
  100 %), and every choice's TPR and FPR stay within 0.4 point of its training values.
  Without `--validate`, 2-fold cross-validation chooses the strict whitelist on half
  the inputs and tests it on the other half: one faulty skip is lost there (reported:
  optimization proved, `validation_tp_preserved` false, `validation_tp_loss` skip 1).
- The whitelist's decision code costs 12 instructions in every call; when probes fire
  (a fault, or a false alarm) their stubs set the status bits, up to 8 instructions per
  pass (2816 per call if all 11 fired on all 32 passes), plus 61 to classify.
