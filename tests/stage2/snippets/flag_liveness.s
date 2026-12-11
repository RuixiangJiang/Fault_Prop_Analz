@ after adds, C is read by bcs (tst writes only N and Z): inserted code may overwrite N, Z and V there, not C
@ stage1: --fault 0x08000000
@ decision: 0x08000002 ALREADY
@ decision: 0x08000004 ALREADY
@ json: d['monitors'][0]['live_flags_after'] == ['CY'] and d['monitors'][0]['free_flags_after'] == ['NG', 'ZR', 'OV']

ldr    r0, [r4]
adds   r1, r0, #1
tst    r1, #1
bcs.n  skip
str    r1, [r4]
skip:
bx     lr
