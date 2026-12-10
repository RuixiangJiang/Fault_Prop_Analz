@ stored value reloaded; [r5] is disjoint from [r4 + 8] under --noalias
@ run: --fault 0x08000480 --noalias
@ affected: 0x08000482 0x08000484

0x08000480: LDR R0, [R4]
0x08000482: STR R0, [R4, #8]
0x08000484: LDR R6, [R4, #8]
0x08000486: LDR R7, [R4, #12]
0x08000488: LDR R1, [R5]
