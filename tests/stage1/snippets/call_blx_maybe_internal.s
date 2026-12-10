@ blx r3 may call helper: ZR flows into it and is read by beq
@ run: --fault 0x08000000
@ affected: 0x08000006 0x0800000a
@ expect: mov.w r1, r0 -> movs.w: UNSAFE
@ expect: target is inside the snippet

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
