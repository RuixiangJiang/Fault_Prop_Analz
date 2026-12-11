@ cmp overwrites every flag the s-form writes before bne reads Z
@ stage1: --fault 0x08000000
@ decision: 0x08000002 CONVERT
@ decision: 0x08000006 ALREADY

ldr    r0, [r4]
add.w  r1, r0, #1
cmp    r1, #3
bne.n  skip
str    r1, [r4]
skip:
bx     lr
