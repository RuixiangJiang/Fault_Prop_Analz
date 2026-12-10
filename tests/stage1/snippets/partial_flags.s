@ skipped adds: ANDS rewrites N and Z, V stays stale, so only movvs is affected
@ run: --fault 0x08000480 --model skip
@ affected: 0x08000486

0x08000480: ADDS  R1, R0, #1
0x08000482: ANDS  R2, R3
0x08000484: IT    VS
0x08000486: MOVVS R5, #1
0x08000488: IT    EQ
0x0800048A: MOVEQ R6, #1
