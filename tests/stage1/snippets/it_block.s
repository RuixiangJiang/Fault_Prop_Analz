@ faulted flags decide an IT-predicated instruction
@ run: --fault 0x08000480
@ affected: 0x08000482 0x08000486 0x08000488

0x08000480: LDR   R0, [R4]
0x08000482: CMP   R0, #0
0x08000484: IT    EQ
0x08000486: MOVEQ R1, #5
0x08000488: ADD.W R2, R1, #1
0x0800048C: ADD.W R3, R5, #1
