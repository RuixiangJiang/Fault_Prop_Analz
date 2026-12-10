@ a conditional return keeps the fall-through path: ZR is read by beq
@ run: --fault 0x08000000
@ affected: 0x08000004
@ expect: mov.w r1, r0 -> movs.w: UNSAFE
@ expect: ZR is read by beq.n

ldr   r0, [r4]
cmp   r5, r6
mov.w r1, r0
it    vs
bxvs  lr
beq.n target
mov.w r2, #1
target:
bx    lr
