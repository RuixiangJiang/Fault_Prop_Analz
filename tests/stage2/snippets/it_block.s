@ IT blocks: every predicated instruction reads the flags, so only the last one may change them; addeq.w is 32 bits and converts in place
@ stage1: --fault 0x08000000
@ decision: 0x08000002 ALREADY
@ decision: 0x08000006 UNSAFE
@ decision: 0x0800000a UNSAFE
@ decision: 0x0800000e CONVERT
@ expect: ZR is read by movne r3, #7 (0x800000a)
@ expect: addseq.w r1, r0, #1
@ json: d['monitors'][1]['in_it_block'] and d['monitors'][1]['must_write'] == [] and d['monitors'][1]['may_write'] == ['NG', 'ZR', 'CY', 'OV']

ldr     r0, [r4]
cmp     r0, #5
itt     ne
addne.w r2, r0, #2
movne   r3, #7
it      eq
addeq.w r1, r0, #1
str     r1, [r4]
str     r2, [r4, #4]
str     r3, [r4, #8]
bx      lr
