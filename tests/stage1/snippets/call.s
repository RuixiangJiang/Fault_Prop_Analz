@ external call (AAPCS): a tainted argument taints the results, callee-saved r4 stays clean
@ run: --fault 0x08000480
@ affected: 0x08000482 0x08000486

0x08000480: LDR   R0, [R4]
0x08000482: BL    0x08000800
0x08000486: ADD.W R6, R1, #0
0x0800048A: ADD.W R7, R4, #0
