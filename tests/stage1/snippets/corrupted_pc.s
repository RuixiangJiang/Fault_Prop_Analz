@ corrupted pc: the faulty run may continue anywhere
@ run: --fault 0x08000000 --model regs --regs pc
@ affected: 0x08000002 0x08000006
@ validate: --fault 0x08000000 --model regs --regs pc
@ verdict: UNSUPPORTED: concrete injection for pc is not implemented.
@ random: UNSUPPORTED

nop
mov.w r0, #1
add.w r1, r0, #2
