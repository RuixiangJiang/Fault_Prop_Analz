@ adc reads C: the s-form of the add before it must not write C
@ stage1: --fault 0x08000002
@ decision: 0x08000004 UNSAFE
@ expect: CY is read by adc.w r5, r5, #0 (0x8000008)
@ decision: 0x08000000 ALREADY
@ decision: 0x08000008 CONVERT

adds   r2, r2, r3
ldr    r0, [r4]
add.w  r1, r0, #1
adc.w  r5, r5, #0
str    r1, [r4]
str    r5, [r4, #4]
bx     lr
