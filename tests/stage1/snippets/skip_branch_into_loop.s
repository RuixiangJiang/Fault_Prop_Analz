@ skipped branch: the fall-through loop has a predecessor (itself) but is reached only through the skip; the dataflow must follow that edge
@ run: --fault 0x08000480 --model skip
@ affected: 0x08000482 0x08000484 0x08000486 0x08000488 0x0800048a

0x08000480: B.N   0x0800048A
0x08000482: MOVS  R0, #1
0x08000484: CMP   R2, #0
0x08000486: BNE   0x08000482
0x08000488: B.N   0x0800048A
0x0800048A: ADD.W R3, R0, #1
