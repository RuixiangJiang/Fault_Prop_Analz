@ addw #128 has adds.w (modified immediate), addw #1665 has none
@ run: --fault 0x08000000
@ affected: 0x08000002 0x08000006
@ expect: addw r1, r0, #128 -> adds.w: SAFE
@ expect: addw r2, r0, #1665: UNAVAILABLE

ldr   r0, [r4]
addw  r1, r0, #128
addw  r2, r0, #1665
cmp   r5, #0
bx    lr
