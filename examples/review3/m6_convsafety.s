ldr    r0, [r4]
cmp    r5, #0
add.w  r1, r0, #1
lsls.w r2, r6, r7
bcs.n  target
mov.w  r3, #1
target:
nop
