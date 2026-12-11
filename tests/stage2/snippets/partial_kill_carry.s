@ tst #1 writes N and Z but keeps C: C of adds.w would reach bcs
@ stage1: --fault 0x08000002
@ decision: 0x08000004 UNSAFE
@ decision: 0x08000008 ALREADY
@ expect: CY is read by bcs.n
@ decision: 0x08000000 ALREADY

cmp    r5, r6
ldr    r0, [r4]
add.w  r1, r0, #1
tst    r1, #1
bcs.n  skip
str    r1, [r4]
skip:
bx     lr
