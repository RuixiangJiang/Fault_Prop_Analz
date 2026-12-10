@ skipped store: the load from the same word and its user are affected, the post-incremented base is not
@ run: --fault 0x08000480 --model skip
@ affected: 0x08000482 0x0800048a

0x08000480: STR   R5, [R0]
0x08000482: LDR.W R1, [R0], #4
0x08000486: ADD.W R2, R0, #0
0x0800048A: ADD.W R3, R1, #0
