@ checker: Q cannot be corrupted concretely
@ run: --fault 0x08000000 --model regs --regs Q
@ affected: 0x08000002 0x08000006
@ validate: --fault 0x08000000 --model regs --regs Q
@ verdict: UNSUPPORTED: concrete injection for Q is not implemented.
@ random: UNSUPPORTED

nop
mrs   r0, APSR
add.w r1, r0, #1
