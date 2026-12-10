@ ANDS with a shifted register: C = r0[31]; SLEIGH omits that write (Ghidra #6568)
@ run: --fault 0x08000000
@ affected: 0x08000004 0x08000008 0x0800000c

ldr    r0, [r4]
cmp    r3, r3
ands.w r1, r2, r0, lsl #1
adc.w  r5, r6, r7
add.w  r8, r5, #1
