ldr   r0, [r4]
cmp   r5, r6
mov.w r1, r0
it    vs
bxvs  lr
beq.n target
mov.w r2, #1
target:
bx    lr
