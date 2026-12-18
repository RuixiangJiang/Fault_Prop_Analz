# decompose (ML-DSA / Dilithium)

`decompose` splits a coefficient `a` in [0, Q-1] (Q = 8380417) into
`a = a1 * 2 GAMMA2 + a0` with `-GAMMA2 < a0 <= GAMMA2` (GAMMA2 = (Q-1)/32 =
261888), except that `a1 = 16` becomes `a1 = 0, a0 = a0 - 1` (the reference
rounding.c). It is the second routine of the Stage 3 tests, next to Kyber's
`poly_tomsg`: another scheme, a register input instead of an array, a conditional
correction done with a mask, and no loop.

```
arm-none-eabi-gcc -O3 -mcpu=cortex-m4 -mthumb -mslow-flash-data -c decompose.c -o decompose_O3.o
arm-none-eabi-objdump -d decompose_O3.o > decompose_O3.dis
```

`-mslow-flash-data` makes GCC build the 32-bit constant Q with `movw`/`movt`.
Without it, Q comes from a literal pool after `bx lr`, and Stage 1 keeps no data
words of a listing, so Stage 3 could not know its value (it stops with "a literal
pool"). The instructions are otherwise those of `-O3`.

**Domain** (`domain.json`): `a` in r1 takes any value of [0, Q-1] (poly_decompose
calls it on coefficients in standard representation); r0 points to `a0`, a 4-byte
word anywhere in SRAM. The caller gets `a1` in r0 and `a0`.

## Stage 3, fault `0x6` (`a1 * 1025`)

```
python -m fault_prop.stage1 examples/decompose/decompose_O3.dis --fault 0x6 --noalias --json s1.json
python -m fault_prop.stage2 s1.json --json s2.json
python -m fault_prop.stage3 s2.json --domain examples/decompose/domain.json \
    --fault-models reg-writeback,skip,computation --json s3.json
```

One path of 16 instructions; 10 candidate points (the site and the 9
register-writing instructions of its slice; the `str` of `a0` at `0x30` writes only
memory and is listed as unobserved), 532 solver queries for the invariants (of the
registers and of their output-sensitive parts), 410 for the benign sets of 86 probes
(3 s): the original set of 75 (whole registers and every flag; 18 of them passive, at
the 9 points whose instruction sets flags) and the output-sensitive set of 46, 35
probes being in both. Nothing reads those flags before the next flag-setting
instruction, so the output-sensitive set has no passive probe. Every invariant is tight (no solver timeout), and each follows from the code by hand
and matches a brute force over every `a` in [0, Q-1] (`tests/stage3/test_stage3.py`,
`DECOMPOSE_O3`):

| point | instruction | reg | signed | unsigned | known bits | relations |
|---|---|---|---|---|---|---|
| `0x0006` | `adds.w r3, r3, r3, lsl #10` | r3 | [0, 67108800] | [0x0, 0x3ffffc0] | - | - |
| `0x000a` | `adds.w r3, r3, #2097152` | r3 | [2097152, 69205952] | [0x200000, 0x41fffc0] | - | - |
| `0x000e` | `ubfx r3, r3, #22, #4` | r3 | [0, 15] | [0x0, 0xf] | - | - |
| `0x0012` | `subs.w r2, r3, r3, lsl #10` | r2 | [-15345, 0] | [0x0, 0xfffffc01] | bits 0x3f0 = 0x0 | bit 10 = bit 0 |
| `0x0016` | `adds.w r1, r1, r2, lsl #9` | r1 | [-261887, 8380416] | any | - | bit 20 = bit 19; bit 21 = bit 20; bit 22 = bit 21 |
| `0x001a` | `rsbs ip, r1, #4177920` | r12 | [-4202496, 4439807] | [0x3bc100, 0xffc3deff] | - | r12 = 4177920 - r1 |
| `0x0022` | `adds.w ip, ip, #12288` | r12 | [-4190208, 4452095] | [0x3bf100, 0xffc40eff] | - | r12 = 4190208 - r1 |
| `0x002a` | `ands.w r2, r2, ip, asr #31` | r2 | [0, 8380417] | [0x0, 0x7fe001] | bits 0x1ffe = 0x0 | bit 13 = bit 0; bit 14 = bit 13; bit 15 = bit 14; bit 16 = bit 15; bit 17 = bit 16; bit 18 = bit 17; bit 19 = bit 18; bit 20 = bit 19; bit 21 = bit 20; bit 22 = bit 21 |
| `0x002e` | `subs r1, r1, r2` | r1 | [-261888, 261888] | any | - | - |
| `0x0032` | `movs r0, r3` | r0 | [0, 15] | [0x0, 0xf] | - | r0 = r3 |

The solver finds the routine's own contract: `a1` in [0, 15] (`0x0e`, `0x32`), the
mask `0` or `Q` (`0x2a`: bits 1-12 zero, bits 13-22 equal to bit 0), and `a0` in
[-GAMMA2, GAMMA2] (`0x2e`). Before the correction (`0x16`), `a0` is either small
or, for `a1 = 16`, `a` itself (up to Q - 1): bits 19-22 are then all equal (all 0
or all 1), which the interval alone does not say. Where the signed interval holds
0, the unsigned one is the smallest non-negative and the largest negative value:
`r2 = -1023 a1` at `0x12` is 0 or at most -1023 (`0xfffffc01`), and `r12` at
`0x1a`/`0x22` (`0x3fc000 - r1`) is never in the gap around 0
([0xffc3df00, 0x3bc0ff] at `0x1a`), so the bit relations of bits 19-22 there follow
from the intervals and are not listed.

**Output-sensitive bits.** The outputs are `a1` (r0) and `a0` (stored). `ubfx` takes
bits 22-25 of `a1 * 1025 + 2^21`, and carries come from below, so only bits 0-25 of
`a1 * 1025` reach them, and only bits 22-25 of the sum; `-1023 a1` is shifted left by 9
into the 32-bit `r1`, so only its bits 0-22; `r12` only matters through its sign
(`asr #31`). The other registers count in full. The fields' invariants, by hand
(`DECOMPOSE_OUT`):

| point | reg | output bits | field | signed | unsigned | known bits | relations |
|---|---|---|---|---|---|---|---|
| `0x0006` | r3 | 0x3ffffff | `(r3 << 6)` | [-2147420096, 2147481600] | [0x0, 0xfffff000] | - | - |
| `0x000a` | r3 | 0x3c00000 | `((r3 >> 22) << 28)` | [-2147483648, 1879048192] | [0x0, 0xf0000000] | - | - |
| `0x0012` | r2 | 0x7fffff | `(r2 << 9)` | [-7856640, 0] | [0x0, 0xfff80200] | bits 0x7e000 = 0x0 | bit 19 = bit 9 |
| `0x0022` | r12 | 0x80000000 | `(r12 & 0x80000000)` | [-2147483648, 0] | [0x0, 0x80000000] | - | - |

`r3 = 1025 m` (m = (a + 127) >> 7) is below 2^26, so its field is the whole value,
times 64; in signed order it wraps at 2^25: the largest value below is 1025 x 32736,
the smallest above 1025 x 32737. Bits 22-25 of the sum are `a1` and take all 16
values, and the sign of `r12` both: no interval or bit probe there. Every relation is
a check of its register with the other one as the reference: `r12 = 4177920 - r1` at
`0x1a` and `r0 = r3` at `0x32` (r3 is dead after `movs r0, r3`, but r0 counts in full)
are in both sets; `r12 = 4190208 - r1` at `0x22` is in the original set as is and in
the output-sensitive set on r12's sign alone (`rsb`, add the constant, `eor` with r12,
`tst #0x80000000`).

**Campaign**: 1000 random inputs (a uniform in [0, Q-1]), one fault per run at
the site; every run reached and injected, no fault-free run flagged, every faulty
run returned with a wrong output (no crash, hang or exit error). The flags at
entry are random (the domain allows any).

| model | probe set | runs | faulty | right output | TP | FN | FP | TN | TPR | FPR | precision | accuracy |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| register write-back corruption | original | 34,000 | 6856 | 27,144 | 6856 | 0 | 6072 | 21,072 | **100.00 %** | 22.37 % | 53.03 % | 82.14 % |
| register write-back corruption | output-sensitive | 34,000 | 6856 | 27,144 | 6856 | 0 | 72 | 27,072 | **100.00 %** | 0.27 % | 98.96 % | 99.79 % |
| instruction skip | original | 1000 | 928 | 72 | 928 | 0 | 37 | 35 | **100.00 %** | 51.39 % | 96.17 % | 96.30 % |
| instruction skip | output-sensitive | 1000 | 928 | 72 | 928 | 0 | 0 | 72 | **100.00 %** | 0.00 % | 100.00 % | 100.00 % |
| computation corruption | original | 34,000 | 6856 | 27,144 | 6856 | 0 | 6072 | 21,072 | **100.00 %** | 22.37 % | 53.03 % | 82.14 % |
| computation corruption | output-sensitive | 34,000 | 6856 | 27,144 | 6856 | 0 | 72 | 27,072 | **100.00 %** | 0.27 % | 98.96 % | 99.79 % |

All 86 probes together detect what the original set detects (the output-sensitive
set adds no detected run here).

`adds.w` at the site writes N, Z, C and V, but computation corruption sets only N
and Z from the wrong result and nothing reads them before the next flag-setting
instruction, so it gives exactly the write-back runs.

A skipped `adds.w` leaves the flags of the caller. The original set's passive probe at
the site (`nzcv` or `nZcv` in every fault-free run) flags a skip whenever those
differ, 37 of the 72 skips that leave the output right; but the next `adds.w`
overwrites them before anything reads them, so the output-sensitive set has no such
probe and no skip false alarm.

One probe alone reaches the whole TPR with no false alarm: the range of the output
`a0` at `0x2e` (`r1 in [-261888, 261888]`, probe 76, in both sets: `sub`, then an
unsigned compare, `bhi` to the handler) detects 6856 of 6856 faulty write-back runs
and 928 of 928 faulty skips, and flags none of the runs with the right output. The
unsigned range of `r12` at `0x1a` (`[0x3bc100, 0xffc3deff]`, probe 48) catches every
faulty skip too, with no false alarm. The original set's 6072 write-back false alarms
come from probes on intermediate values: a corrupted `a1 * 1025` out of its range in
bits 26-31, which the `ubfx` then drops (and the passive probe at `0x0a`, 1072 of
them). Checking only bits 0-25 leaves 72: `r3 = 0xffffffff`, whose field is out of
range (probe 10, `(r3 << 6) <= 0xfffff000` unsigned), but for those inputs bits 22-25
of the sum still give the right `a1`. Stage 4's cheapest choice here is still that
one probe (22 bytes as built; two scratch registers).

## Stage 4: probes and rule

```
python -m fault_prop.stage3 s2.json --domain examples/decompose/domain.json \
    --fault-models reg-writeback,skip,computation --json s3.json
python -m fault_prop.stage3 s2.json --domain examples/decompose/domain.json \
    --fault-models reg-writeback,skip,computation --campaign-seed 12 --json s3_test.json
python -m fault_prop.stage4 s3.json --validate s3_test.json
```

86 probes, 19 distinct columns (52 flag no run), 26 observation patterns. In every rule
class and mode the choice is the one probe above, `r1 in [-261888, 261888]` at `0x2e`
(6 instructions and `bhi`: 7 instructions per call, 26 bytes; all 86 probes: 430 and
1614): 100 % TPR and 0 % FPR for write-back, skip and computation corruption, on the
1000 inputs of the campaign and on the 1000 others of the test campaign
(`--campaign-seed 12`; no input in common), where all 86 probes have 22.33 %, 57.41 %
and 22.33 % FPR. The function has one path: every point passes once per call.
