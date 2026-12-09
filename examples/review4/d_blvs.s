ldr   r0, [r4]
cmp   r5, r6
mov.w r1, r0
it    vs
blvs  0x08000800
beq.n target
mov.w r2, #1
target:
nop
