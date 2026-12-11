@ the add's flags reach bne: UNSAFE (a test forces the conversion and checks that the checker sees the different exit address)
@ stage1: --fault 0x08000000
@ decision: 0x08000002 ALREADY
@ decision: 0x08000004 UNSAFE

ldr    r0, [r4]
cmp    r5, #0
add.w  r1, r0, #1
bne.n  0x08000080
