@ adds.w would overwrite Z, which bne reads from the earlier cmp
@ stage1: --fault 0x08000002
@ decision: 0x08000004 UNSAFE
@ expect: ZR is read by bne.n
@ decision: 0x08000000 ALREADY

cmp    r5, #0
ldr    r0, [r4]
add.w  r1, r0, #1
bne.n  skip
str    r1, [r4]
skip:
bx     lr
