@ bic of a pointer leaves its object: r3 may be r5's buffer even under --noalias
@ run: --fault 0x08000000 --noalias
@ affected: 0x08000006 0x08000008 0x0800000a

ldr   r0, [r1]
bic.w r3, r4, #255
str   r0, [r3]
ldr   r6, [r5]
add.w r7, r6, #1
