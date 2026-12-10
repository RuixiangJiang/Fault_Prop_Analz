cmp   r5, #0
ldr   r0, [r4]
mov.w r1, r0
beq.n target
mov.w r2, #1
target:
nop
