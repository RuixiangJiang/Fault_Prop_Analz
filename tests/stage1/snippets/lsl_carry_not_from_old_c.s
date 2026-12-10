@ C comes from the shifted register only; a tainted old C must not leak through
@ run: --fault 0x08000480 --model skip
@ affected: none

0x08000480: ADDS  R1, R0, #1
0x08000482: LSLS  R2, R3, #3
0x08000484: ADD.W R5, R2, #0
