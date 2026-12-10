@ flags from the faulted value decide a branch: the instructions it skips are control-dependent
@ run: --fault 0x08000480
@ affected: 0x08000482 0x08000484 0x08000486 0x08000488 0x0800048a

0x08000480: LDR   R0, [R4]
0x08000482: CMP   R0, #3
0x08000484: BEQ   0x0800048A
0x08000486: MOVS  R6, #1
0x08000488: ADDS  R5, R5, #1
0x0800048A: ADD.W R7, R6, #0
0x0800048E: ADD.W R2, R3, #4
