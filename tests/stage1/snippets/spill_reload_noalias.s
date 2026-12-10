@ from the stack before each use; the second load of msg[0] must see the tainted byte even with --noalias (store-to-load forwarding keeps 'r0@in')
@ run: --fault 0x08000482 --noalias
@ affected: 0x08000486 0x0800048a

0x08000480: STR   R0, [SP, #4]
0x08000482: LDR   R1, [R4]
0x08000484: LDR   R3, [SP, #4]
0x08000486: STRB  R1, [R3, #0]
0x08000488: LDR   R2, [SP, #4]
0x0800048A: LDRB  R5, [R2, #0]
0x0800048C: LDR   R6, [SP, #8]
