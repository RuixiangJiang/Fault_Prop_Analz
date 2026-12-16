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
one computation on one coefficient, so the solver works on one representative: 119
queries for the invariants, 411 for the benign sets of 93 probes (19 s). The 12
points after the site set flags, so each also has a passive probe: the program's own
N:Z:C:V there. Every invariant is tight and follows from the code by hand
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

**Probes** at the site (all 93 are in the report and the JSON):

| probe | instructions | flags | benign | check |
|---|---|---|---|---|
| `lr in [-1663, 4993]` | `addw r4, lr, #0x67f` ; `cmp r4, #0x1a00` | C Z | `cz` `CZ` | `bhi` |
| `lr >= -1663` | `movw r4, #0xf981` ; `movt r4, #0xffff` ; `cmp lr, r4` | N V | `nv` | `bmi` |
| `lr <= 4993` | `movw r4, #0x1381` ; `cmp lr, r4` | N Z V | `nZv` `Nzv` | lookup |
| `lr <= 4993` (bgt form) | the same | N Z V | `nzV` `nZv` `Nzv` | `bgt` |
| `lr >= 0x1` unsigned | `cmp lr, #1` | C | `C` | `bcc` |
| `lr bit 0 = 1` | `tst lr, #1` | Z | `z` | `beq` |

`addw` sets no flags, so the site has no passive probe. After `rsbs r4, lr, lr, lsl
#6` (`0x36`) the program's flags are `nzCv` or `Nzcv` in every fault-free run (r4 is
never 0), a passive probe with a lookup and its `beq` form.

r4 is dead after `0x32`, so every scratch register there is free.

**Campaign**: each input faults one execution k = t mod 32 of `0x32`; the faulted
coefficient `a[8k+1]` takes each of its 3329 values once, the other coefficients
are random. Every run reached the site and was injected; no fault-free run was
flagged by any probe; every faulty run returned with a wrong `msg` (no crash,
hang, exit error or side effect). Only the output decides: a run whose `msg` is
right counts as fault-free, and flagging it is a false alarm.

| model | runs | faulty | right output | TP | FN | FP | TN | TPR | FPR | precision | accuracy |
|---|---|---|---|---|---|---|---|---|---|---|---|
| instruction skip | 3329 | 1664 | 1665 | 1664 | 0 | 1665 | 0 | **100.00 %** | 100.00 % | 49.98 % | 49.98 % |
| register write-back corruption | 113,186 | 38,812 | 74,374 | 34,191 | 4621 | 40,586 | 33,788 | **88.09 %** | 54.57 % | 45.72 % | 60.06 % |

`addw` sets no flags, so computation corruption gives the same runs as write-back
corruption. Every write-back run was activated but one (`lr = 0xffffffff` when it
already is, a = -833).

A skip leaves `lr = 2a`: even, so `tst lr, #1` flags every skip; half of them do
not change the message bit (`2a` and `2a + 1665` round to the same bit), hence the
FPR of 100 %.

Register write-back corruption, per fault value (3329 runs each):

| fault value | faulty | TP | FP |
|---|---|---|---|
| flip bit 0 | 0 | 0 | 3329 |
| flip bit 1-7 | 2 each | 0 | 1 each (127 for bit 7) |
| flip bit 8-10 | 254-766 | 0 | 127-641 |
| flip bit 11, 12 | 1149, 2945 | 383, 2047 | 898, 384 |
| flip bit 13-28 | 195-3329 each | all | 0-3134 |
| flip bit 29-31 | 0 | 0 | 3329 each |
| set 0 | 1664 | 1664 | 1665 |
| set 0xffffffff | 1665 | 0 | 0 |

The 4621 undetected faulty runs are flips of bits 1-12 that keep `lr` odd and inside
[-1663, 4993], and `lr = -1` (odd, inside the range): values some valid coefficient
also gives at this point. No probe downstream sees more: the chain after the site
only multiplies `lr` by constants, so its invariants are those of `lr`. Telling
these runs apart needs a relation between `lr` and the coefficient, which the
`addw` overwrites. The false alarms are corruptions the message bit does not depend
on: flipping bit 0 (`lr` even, 3329 runs) and bits 29-31 (out of range, 9987 runs)
never changes `t = (lr * 80635 >> 28) & 1`.

Each probe as the only check, the best ones for write-back corruption:

| probe | check | TP | FN | FP | TN | TPR | FPR | precision |
|---|---|---|---|---|---|---|---|---|
| `0x32 lr in [-1663, 4993]` | `bhi` | 32,527 | 6285 | 35,593 | 38,781 | 83.81 % | 47.86 % | 47.75 % |
| `0x36 r4 in [-104769, 314559]` | `bhi` | 32,527 | 6285 | 35,593 | 38,781 | 83.81 % | 47.86 % | 47.75 % |
| `0x3a lr in [-26819201, 80522111]` | `bhi` | 26,000 | 12,812 | 31,519 | 42,855 | 66.99 % | 42.38 % | 45.20 % |
| `0x32 lr <= 4993` (bgt form) | `bgt` | 23,262 | 15,550 | 25,208 | 49,166 | 59.94 % | 33.89 % | 47.99 % |
| `0x42 lr bit 3 = bit 2, bit 4 = bit 3` | `bne` | 20,606 | 18,206 | 26,975 | 47,399 | 53.09 % | 36.27 % | 43.31 % |
| `0x3a` the program's N:Z:C:V (passive) | lookup | 11,258 | 27,554 | 16,416 | 57,958 | 29.01 % | 22.07 % | 40.68 % |
| `0x32 lr >= 0x1` unsigned | `bcc` | 1664 | 37,148 | 1666 | 72,708 | 4.29 % | 2.24 % | 49.97 % |
| `0x32 lr bit 0 = 1` | `beq` | 1664 | 37,148 | 4994 | 69,380 | 4.29 % | 6.71 % | 24.99 % |

The range at the site and the parity together reach the full 88.09 %: they are the
whole detection here. The passive probes and the unsigned ranges add no detected
run: a corrupted `lr` that changes the flags of the chain is already out of the
site's range or even, and the only value the unsigned range at the site excludes
beyond the signed one is `lr = 0`, which is even.
