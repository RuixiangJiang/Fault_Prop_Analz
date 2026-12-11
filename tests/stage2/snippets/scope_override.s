@ the same program, Stage 2 given --scope function: the flags are dead after the function returns, so mul.w converts too (muls + nop)
@ stage1: --fault 0x08000000 --scope region --region 0x08000000:0x08000008
@ stage2: --scope function
@ decision: 0x08000002 CONVERT
@ decision: 0x08000006 ALREADY
@ decision: 0x08000008 CONVERT
@ expect: mul.w r2, r2, r0: UNSAFE in Stage 1 for fault 0x8000000:data, SAFE here (other --scope/--region)

ldr    r0, [r4]
add.w  r1, r0, #1
cmp    r1, #3
mul.w  r2, r2, r0
str    r1, [r4]
str    r2, [r4, #4]
bx     lr
