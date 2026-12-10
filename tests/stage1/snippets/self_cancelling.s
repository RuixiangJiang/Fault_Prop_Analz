@ x ^ x and x - x are 0 whatever x is
@ run: --fault 0x08000000
@ affected: 0x08000012

ldr   r0, [r4]
eor.w r1, r0, r0
sub.w r2, r0, r0
add.w r3, r1, #1
add.w r5, r2, #1
add.w r6, r0, #1
