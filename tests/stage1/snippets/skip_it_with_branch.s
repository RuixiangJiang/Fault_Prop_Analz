@ skipped IT: the predicated beq becomes an unconditional b
@ run: --fault 0x08000002 --model skip
@ affected: 0x08000004 0x08000006 0x0800000a

cmp    r0, #0
it     eq
beq.n  target
mov.w  r4, #1
target:
add.w  r5, r4, #1
