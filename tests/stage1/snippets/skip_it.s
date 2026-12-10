@ skipped IT: the predicated MOVS runs unconditionally (and sets flags)
@ run: --fault 0x08000482 --model skip
@ affected: 0x08000484 0x08000486

0x08000480: CMP   R0, #0
0x08000482: IT    EQ
0x08000484: MOVEQ R1, #5
0x08000486: ADD.W R2, R1, #1
0x0800048A: ADD.W R3, R4, #1
