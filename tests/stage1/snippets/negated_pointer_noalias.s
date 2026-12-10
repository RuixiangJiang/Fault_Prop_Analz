@ 0 - r4 is no pointer into r4's object: it may alias r5 even under --noalias
@ run: --fault 0x08000000 --noalias
@ affected: 0x08000006 0x08000008 0x0800000a

ldr    r0, [r1]
rsb.w  r3, r4, #0
str    r0, [r3]
ldr    r6, [r5]
add.w  r7, r6, #1
