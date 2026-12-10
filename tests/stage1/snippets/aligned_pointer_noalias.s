@ aligning a pointer down by up to 3 bytes can leave its object too
@ run: --fault 0x08000000 --noalias
@ affected: 0x08000006 0x08000008 0x0800000a

ldrb  r0, [r1]
bic.w r3, r4, #3
strb  r0, [r3]
ldrb  r6, [r5]
add.w r7, r6, #1
