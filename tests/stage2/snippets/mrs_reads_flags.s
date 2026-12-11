@ mrs reads all four flags: converting the add would change r2
@ stage1: --fault 0x08000000
@ decision: 0x08000002 UNSAFE
@ expect: NG is read by mrs r2, CPSR (0x8000006)
@ validate: INCONCLUSIVE

ldr    r0, [r4]
add.w  r1, r0, #1
mrs    r2, APSR
str    r1, [r4]
str    r2, [r4, #4]
bx     lr
