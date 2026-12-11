@ --model regs corrupts r1 after the add at the fault site: its flags cannot differ, so --observing-only does not convert it
@ stage1: --fault 0x08000002 --model regs --regs r1
@ stage2: --observing-only
@ decision: 0x08000002 NOT_OBSERVING
@ decision: 0x08000006 CONVERT
@ expect: safe, but no fault makes its flags differ

ldr    r0, [r4]
add.w  r1, r0, #1
add.w  r2, r1, #2
str    r2, [r4]
bx     lr
