@ first example: the loaded value reaches three adds, two of them combine
@ run: --fault 0x08000480
@ affected: 0x08000482 0x08000486 0x0800048a 0x08000492

0x08000480: LDR   R0, [R4]
0x08000482: ADD.W R1, R0, #1
0x08000486: ADD.W R2, R0, #2
0x0800048A: ADD.W R3, R0, #3
0x0800048E: MOV.W R5, #10
0x08000492: ADD.W R6, R1, R2
