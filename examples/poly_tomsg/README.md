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


## Stage 3: benign flag sets and detection (-O3, fault `0x32`)

Fault site `0x32: f20e 6e81  addw lr, lr, #1665`: the `+ 1665` of coefficient 8k+1
in `t = ((a << 1) + 1665) * 80635 >> 28`. `addw` has no flag-setting form, so the
fault can only be seen at the monitor points after it.

```
python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O3.dis --fault 0x32 --noalias --json s1.json
python -m fault_prop.stage2 s1.json --json s2.json
python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json \
    --fault-models skip,reg-writeback,computation --json s3.json
```

**Domain** (`domain.json`). In the Kyber reference decryption (`indcpa_dec`),
`poly_tomsg` gets the output of `poly_reduce`, so every coefficient is a
Barrett-reduced centered representative. `barrett_reduce` maps every int16 to
exactly the 3329 values [-1664, 1664] (checked over all 65536 inputs). `msg` (32
bytes) and `a` (512 bytes) are disjoint buffers anywhere in SRAM, the stack has 64
bytes below sp, the flags at entry are any value. The caller gets `msg` (the output);
`a`, the callee-saved registers and the caller's frame must stay unchanged.

**Stage 2**: 52 instructions converted, 5 already flag-setting, 9 without a
flag-setting form (`addw`, `ubfx`, ...): 57 monitor points; the patched program
passes the static verification.

**Benign sets** (upper case = flag set). One path, 2597 instructions, 1731 monitor
executions, 1885 solver queries; 154 values in all. The function calls nothing, so
no value depends on an unknown: every set is complete and exact.

| address | instruction | origin | executions | benign NZCV |
|---|---|---|---|---|
| `0x0002` | `subs r2, r0, #1` | already | 1 | `nzCv` |
| `0x0004` | `adds.w ip, r1, #512` | converted | 1 | `nzcv` |
| `0x0008` | `movs r0, #0` | already | 1 | `nZcv` |
| `0x0012` | `lsls r3, r3, #1` | already | 32 | `nzcv` `nZcv` `NzCv` |
| `0x0018` | `rsbs r4, r3, r3, lsl #6` | converted | 32 | `nzCv` `Nzcv` |
| `0x001c` | `rsbs r3, r3, r4, lsl #8` | converted | 32 | `nzCv` `Nzcv` |
| `0x0020` | `adds.w r3, r3, r3, lsl #2` | converted | 32 | `nzcv` `NzCv` |
| `0x002e` | `movs.w lr, lr, lsl #1` | converted | 32 | `nzcv` `nZcv` `NzCv` |
| `0x0036` | `rsbs r4, lr, lr, lsl #6` | converted | 32 | `nzCv` `Nzcv` |
| `0x003a` | `rsbs lr, lr, r4, lsl #8` | converted | 32 | `nzCv` `Nzcv` |
| `0x003e` | `adds.w lr, lr, lr, lsl #2` | converted | 32 | `nzcv` `NzCv` |
| `0x0042` | `movs.w lr, lr, lsr #27` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x0046` | `ands.w lr, lr, #2` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x004a` | `orrs.w r3, r3, lr` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x0054` | `movs.w lr, lr, lsl #1` | converted | 32 | `nzcv` `nZcv` `NzCv` |
| `0x005c` | `rsbs r4, lr, lr, lsl #6` | converted | 32 | `nzCv` `Nzcv` |
| `0x0060` | `rsbs lr, lr, r4, lsl #8` | converted | 32 | `nzCv` `Nzcv` |
| `0x0064` | `adds.w lr, lr, lr, lsl #2` | converted | 32 | `nzcv` `NzCv` |
| `0x0068` | `movs.w lr, lr, lsr #26` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x006c` | `ands.w lr, lr, #4` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x0070` | `orrs.w r3, r3, lr` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x007a` | `movs.w lr, lr, lsl #1` | converted | 32 | `nzcv` `nZcv` `NzCv` |
| `0x0082` | `rsbs r4, lr, lr, lsl #6` | converted | 32 | `nzCv` `Nzcv` |
| `0x0086` | `rsbs lr, lr, r4, lsl #8` | converted | 32 | `nzCv` `Nzcv` |
| `0x008a` | `adds.w lr, lr, lr, lsl #2` | converted | 32 | `nzcv` `NzCv` |
| `0x008e` | `movs.w lr, lr, lsr #25` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x0092` | `ands.w lr, lr, #8` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x0096` | `orrs.w r3, r3, lr` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x00a0` | `movs.w lr, lr, lsl #1` | converted | 32 | `nzcv` `nZcv` `NzCv` |
| `0x00a8` | `rsbs r4, lr, lr, lsl #6` | converted | 32 | `nzCv` `Nzcv` |
| `0x00ac` | `rsbs lr, lr, r4, lsl #8` | converted | 32 | `nzCv` `Nzcv` |
| `0x00b0` | `adds.w lr, lr, lr, lsl #2` | converted | 32 | `nzcv` `NzCv` |
| `0x00b4` | `movs.w lr, lr, lsr #24` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x00b8` | `ands.w lr, lr, #16` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x00bc` | `orrs.w r3, r3, lr` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x00c6` | `movs.w lr, lr, lsl #1` | converted | 32 | `nzcv` `nZcv` `NzCv` |
| `0x00ce` | `rsbs r4, lr, lr, lsl #6` | converted | 32 | `nzCv` `Nzcv` |
| `0x00d2` | `rsbs lr, lr, r4, lsl #8` | converted | 32 | `nzCv` `Nzcv` |
| `0x00d6` | `adds.w lr, lr, lr, lsl #2` | converted | 32 | `nzcv` `NzCv` |
| `0x00da` | `movs.w lr, lr, lsr #23` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x00de` | `ands.w lr, lr, #32` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x00e2` | `adds r1, #16` | already | 32 | `nzcv` |
| `0x00e4` | `orrs.w r3, r3, lr` | converted | 32 | `nzcv` `nZcv` |
| `0x00ee` | `movs.w lr, lr, lsl #1` | converted | 32 | `nzcv` `nZcv` `NzCv` |
| `0x00f6` | `rsbs r4, lr, lr, lsl #6` | converted | 32 | `nzCv` `Nzcv` |
| `0x00fa` | `rsbs lr, lr, r4, lsl #8` | converted | 32 | `nzCv` `Nzcv` |
| `0x00fe` | `adds.w lr, lr, lr, lsl #2` | converted | 32 | `nzcv` `NzCv` |
| `0x0102` | `movs.w lr, lr, lsr #22` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x0106` | `ands.w lr, lr, #64` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x010a` | `orrs.w r3, r3, lr` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x0114` | `movs.w lr, lr, lsl #1` | converted | 32 | `nzcv` `nZcv` `NzCv` |
| `0x011c` | `rsbs r4, lr, lr, lsl #6` | converted | 32 | `nzCv` `Nzcv` |
| `0x0120` | `rsbs lr, lr, r4, lsl #8` | converted | 32 | `nzCv` `Nzcv` |
| `0x0124` | `adds.w lr, lr, lr, lsl #2` | converted | 32 | `nzcv` `NzCv` |
| `0x0128` | `movs.w lr, lr, lsr #28` | converted | 32 | `nzcv` `nzCv` `nZcv` `nZCv` |
| `0x012c` | `orrs.w r3, r3, lr, lsl #7` | converted | 32 | `nzcv` `nZcv` |
| `0x0130` | `cmp ip, r1` | already | 32 | `nzCv` `nZCv` |

The values follow from the ranges: `lr = 2a` lies in [-3328, 3328], so `movs.w lr,
lr, lsl #1` is negative with C set (a < 0), zero (a = 0) or positive; `63 lr`,
`16127 lr` and `80635 lr` keep the sign and never overflow (V clear everywhere);
the shifts right and the masks give small non-negative values, zero or not, with C
the last bit shifted out.

**Checks**: 154 of 154 witnesses replayed in Unicorn; 3529 benign runs (3329 cover
runs, which put every coefficient value at every position, and 200 random inputs)
with 6,108,699 monitor executions: no value outside the sets, and every value of
every set seen.

**Campaign**: each input faults one execution k = t mod 32 of `0x32`, the faulted
coefficient `a[8k+1]` takes each of its 3329 values once, the other coefficients
are random. Three fault models apply to `addw` and each is run and reported on its
own (flag corruption and memory data corruption do not apply: `addw` writes no flag
and accesses no memory). Every run reached the site, every fault was injected, every
faulty run returned to the caller; no golden run was flagged.

Only the output decides whether a run is faulty: a run whose `msg` is wrong is a
positive, a run whose `msg` is right counts as fault-free (a negative), whatever
happened inside it, and a detection there is a false alarm. Every faulty run here is
output-corrupt (no crash, hang, exit error or side effect).

| model | runs | faulty | right output | TP | FN | FP | TN | TPR | FPR | precision | accuracy |
|---|---|---|---|---|---|---|---|---|---|---|---|
| instruction skip | 3329 | 1664 | 1665 | 0 | 1664 | 1 | 1664 | **0.00 %** | 0.06 % | 0.00 % | 49.98 % |
| register write-back corruption | 113,186 | 38,812 | 74,374 | 17,661 | 21,151 | 26,245 | 48,129 | **45.50 %** | **35.29 %** | 40.22 % | 58.13 % |
| computation corruption | 113,186 | 38,812 | 74,374 | 17,661 | 21,151 | 26,245 | 48,129 | **45.50 %** | **35.29 %** | 40.22 % | 58.13 % |

`addw` sets no flags, so computation corruption gives exactly the write-back runs.
Every run was activated but one (write-back sets `lr` to all ones when it already is,
a = -833).

Register write-back corruption, per fault value (3329 runs each):

| fault value | faulty | TP | FP |
|---|---|---|---|
| flip bit 0-7 | 0-2 each | 0 | 1 (bit 0), else 0 |
| flip bit 8-14 | 254-2945 each | 0 | 0 |
| flip bit 15 | 783 | 783 | 2546 |
| flip bit 16 | 1566 | 1044 | 0 |
| flip bit 17-23 | 195-3231 each | all but 408 (bit 18) | 98-3134 each |
| flip bit 24, 26-28 | 1560-3329 each | 0 | 0 |
| flip bit 25 | 2704 | 2704 | 625 |
| flip bit 29-31 | 0 | 0 | 3329 each |
| set 0 | 1664 | 1664 | 1665 |
| set 0xffffffff | 1665 | 0 | 0 |

Each monitor point as the only check (TP + FN = 38,812 faulty runs, FP + TN =
74,374 runs with the right output):

| monitor point | TP | FN | FP | TN | TPR | FPR | precision | unique TP |
|---|---|---|---|---|---|---|---|---|
| `0x36 rsbs r4, lr, lr, lsl #6` | 4368 | 34,444 | 5620 | 68,754 | 11.25 % | 7.56 % | 43.73 % | 2704 |
| `0x3a rsbs lr, lr, r4, lsl #8` | 11,258 | 27,554 | 16,416 | 57,958 | 29.01 % | 22.07 % | 40.68 % | 7653 |
| `0x3e adds.w lr, lr, lr, lsl #2` | 7304 | 31,508 | 23,442 | 50,932 | 18.82 % | 31.52 % | 23.76 % | 3177 |
| `0x42 movs.w lr, lr, lsr #27` | 587 | 38,225 | 6463 | 67,911 | 1.51 % | 8.69 % | 8.33 % | 0 |
| `0x46 ands.w lr, lr, #2` | 587 | 38,225 | 6463 | 67,911 | 1.51 % | 8.69 % | 8.33 % | 0 |
| `0x4a orrs.w r3, r3, lr` | 587 | 38,225 | 6463 | 67,911 | 1.51 % | 8.69 % | 8.33 % | 0 |
| `0x54 movs.w lr, lr, lsl #1` | 587 | 38,225 | 6463 | 67,911 | 1.51 % | 8.69 % | 8.33 % | 0 |

Only the instructions of the same coefficient detect anything, plus `0x54` (the
next coefficient's first shift), which shows the V flag `0x3e` left behind (`movs`
with a shift keeps V). `0x42`, `0x46`, `0x4a` and `0x54` detect the same runs,
all of them also detected by `0x3e`, so `0x36`, `0x3a` and `0x3e` alone reach the
same TPR and FPR; each of the three detects faulty runs that the other two miss
(2704, 7653 and 3699; the table's unique TP of 3177 for `0x3e` leaves out the runs
`0x42`-`0x54` also see). The faulty runs that no monitor point sees give a value that
a valid coefficient could also give: skipping the `addw` leaves `lr = 2a`, inside
the range of `2a + 1665`, and the flags after it depend only on the sign and the
range. The false alarms come from corruptions that throw the value out of range in
bits the message bit does not depend on: `t = (lr * 80635 >> 28) & 1` is computed
modulo 2^32, so bits 29-31 of `lr` never reach bit 28 of the product.
