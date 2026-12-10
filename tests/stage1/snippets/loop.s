@ loop: the sum depends on the faulted value; subs recomputes the loop flags
@ run: --fault 0x08000480
@ affected: 0x08000484 0x0800048a

0x08000480: LDR   R0, [R4]
0x08000482: MOVS  R3, #0
0x08000484: ADDS  R3, R3, R0
0x08000486: SUBS  R5, R5, #1
0x08000488: BNE   0x08000484
0x0800048A: ADD.W R6, R3, #0
0x0800048E: ADD.W R7, R5, #0
