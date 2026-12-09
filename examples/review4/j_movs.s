ldr   r0, [r4]
cmp   r5, #0
mov   r1, r0
bcs.n target
mov.w r2, #1
target:
nop
