@ adds.w would write C, which LSLS by register may leave for bcs
@ run: --fault 0x08000000
@ affected: 0x08000004
@ expect: add.w r1, r0, #1 -> adds.w: UNSAFE
@ expect: may leave CY unchanged when the shift amount is zero

ldr    r0, [r4]
cmp    r5, #0
add.w  r1, r0, #1
lsls.w r2, r6, r7
bcs.n  target
mov.w  r3, #1
target:
nop
