ldr   r0, [r1]
cmp   r2, #0
beq.n absolute
mov   r3, r4
b.n   join
absolute:
mov.w r3, #0x20000000
join:
str   r0, [r3]
ldr   r6, [r5]
add.w r7, r6, #1
