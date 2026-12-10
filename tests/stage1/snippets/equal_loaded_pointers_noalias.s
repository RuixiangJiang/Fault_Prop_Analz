@ pointers and may be equal even though r0 != r1
@ run: --fault 0x08000480 --noalias
@ affected: 0x08000486 0x08000488

0x08000480: LDR R2, [R6]
0x08000482: LDR R4, [R0]
0x08000484: LDR R5, [R1]
0x08000486: STR R2, [R4]
0x08000488: LDR R3, [R5]
