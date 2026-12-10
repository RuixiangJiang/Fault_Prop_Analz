@ a pointer reloaded in every loop iteration: [r4] from iteration k and [r4, #4] from iteration k+1 can be the same word, so the reload must see the store
@ run: --fault 0x08000480 --noalias
@ affected: 0x08000482 0x08000486 0x08000488 0x0800048e

0x08000480: LDR   R6, [R1]
0x08000482: LDR.W R4, [R0], #4
0x08000486: LDR   R5, [R4, #4]
0x08000488: STR   R6, [R4]
0x0800048A: SUBS  R7, #1
0x0800048C: BNE   0x08000482
0x0800048E: ADD.W R8, R5, #0
