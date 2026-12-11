@ an external call overwrites the flags (AAPCS), so the flags of the add before it are dead
@ stage1: --fault 0x08000002 --noalias
@ decision: 0x08000004 CONVERT
@ decision: 0x0800000c ALREADY

push   {r4, lr}
ldr    r0, [r4]
add.w  r1, r0, #1
bl     0x08001000
cmp    r0, #0
bne.n  skip
str    r1, [r4]
skip:
pop    {r4, pc}
