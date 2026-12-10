@ r3 = (r4 & 0) | 0x20000000 is an absolute address: it may alias [r5] under --noalias
@ run: --fault 0x08000000 --noalias
@ affected: 0x0800000a 0x0800000c 0x0800000e

ldr   r0, [r1]
and.w r3, r4, #0
orr.w r3, r3, #0x20000000
str   r0, [r3]
ldr   r6, [r5]
add.w r7, r6, #1
