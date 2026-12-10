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
