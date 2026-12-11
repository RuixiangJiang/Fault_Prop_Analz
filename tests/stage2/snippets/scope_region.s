@ --scope region: the flags may be live wherever control leaves the region, so the last instruction of the region is unsafe; cmp kills the add's flags inside the region
@ stage1: --fault 0x08000000 --scope region --region 0x08000000:0x08000008
@ decision: 0x08000002 CONVERT
@ decision: 0x08000006 ALREADY
@ decision: 0x08000008 UNSAFE
@ expect: NG may be live at region exit

ldr    r0, [r4]
add.w  r1, r0, #1
cmp    r1, #3
mul.w  r2, r2, r0
str    r1, [r4]
str    r2, [r4, #4]
bx     lr
