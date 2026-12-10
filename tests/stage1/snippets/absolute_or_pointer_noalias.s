@ r3 is r4 on one path and the absolute address 0x20000000 on the other: may alias [r5] even under --noalias
@ run: --fault 0x08000000 --noalias
@ affected: 0x0800000e 0x08000010 0x08000012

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
