ldr   r0, [r4]
ldr   r3, [r7]
cmp   r5, r6
mov.w r1, r0
blx   r3
b.n   done
helper:
beq.n ret
mov.w r2, #1
ret:
bx    lr
done:
nop
