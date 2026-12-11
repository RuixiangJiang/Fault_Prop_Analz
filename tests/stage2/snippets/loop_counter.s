@ subs overwrites every flag before bne in the loop: the add in the loop converts
@ stage1: --fault 0x08000000
@ decision: 0x08000004 CONVERT
@ decision: 0x08000002 ALREADY
@ decision: 0x08000008 ALREADY

ldr    r0, [r4]
movs   r3, #4
loop:
add.w  r0, r0, #3
subs   r3, r3, #1
bne.n  loop
str    r0, [r4]
bx     lr
