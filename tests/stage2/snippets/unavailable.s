@ addw #1665 and ubfx have no flag-setting form
@ stage1: --fault 0x08000000
@ decision: 0x08000002 UNAVAILABLE
@ decision: 0x08000006 UNAVAILABLE
@ expect: #1665 is not a Thumb-2 modified immediate
@ validate: INCONCLUSIVE

ldr    r0, [r4]
addw   r1, r0, #1665
ubfx   r2, r1, #3, #5
str    r2, [r4]
bx     lr
