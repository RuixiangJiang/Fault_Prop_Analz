@ the fault corrupts the bx target, so Stage 1 lets bx go anywhere (also to bne) and calls the add UNSAFE; without a fault bx goes to target, where cmp kills the flags
@ stage1: --fault 0x08000002 --model regs --regs r0,r3
@ decision: 0x08000002 UNAVAILABLE
@ decision: 0x08000004 CONVERT
@ decision: 0x08000008 CONVERT
@ decision: 0x08000010 ALREADY
@ expect: add.w r1, r0, #1: UNSAFE in Stage 1 for fault 0x8000002:regs:r0,r3, SAFE here (fault-induced control flow)

ldr    r0, [r4]
adr    r3, target
add.w  r1, r0, #1
orr.w  r3, r3, #1
bx     r3
reader:
bne.n  skip
target:
cmp    r1, #0
beq.n  skip
str    r1, [r4]
skip:
bx     lr
