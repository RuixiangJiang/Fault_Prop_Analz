@ pieces of a 4-byte temporary; taint must survive the size change
@ run: --fault 0x08000480
@ affected: 0x08000482 0x08000486

0x08000480: LDR    R2, [R0]
0x08000482: UADD16 R3, R2, R4
0x08000486: ADD.W  R5, R3, #0
0x0800048A: ADD.W  R6, R4, #0
