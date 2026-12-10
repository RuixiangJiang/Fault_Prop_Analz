@ --model regs: ZR corrupted after cmp decides the IT-predicated mov
@ run: --fault 0x08000480 --model regs --regs ZR
@ affected: 0x08000484

0x08000480: CMP   R0, #3
0x08000482: IT    EQ
0x08000484: MOVEQ R1, #1
0x08000486: ADDS  R2, R3, #1
