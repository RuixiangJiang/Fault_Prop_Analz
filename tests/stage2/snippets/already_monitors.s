@ adds and cmp set flags already: monitors as they are
@ stage1: --fault 0x08000000
@ decision: 0x08000002 ALREADY
@ decision: 0x08000004 ALREADY
@ json: len(d['monitors']) == 2 and d['patches'] == []

ldr    r0, [r4]
adds   r1, r0, #1
cmp    r1, r5
bne.n  skip
str    r1, [r4]
skip:
bx     lr
