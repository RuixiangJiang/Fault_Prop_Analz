@ two Stage-1 files: candidates are merged, each records the faults that reach it
@ stage1: --fault 0x08000000 --noalias
@ stage1: --fault 0x08000002 --noalias
@ decision: 0x08000004 CONVERT
@ decision: 0x08000008 CONVERT
@ json: [c['propagated'] for c in d['candidates']] == [['0x8000000:data:noalias'], ['0x8000000:data:noalias', '0x8000002:data:noalias']]
@ json: sorted(d['monitors'][1]['observed']) == ['0x8000000:data:noalias', '0x8000002:data:noalias']

ldr    r0, [r4]
ldr    r5, [r6]
add.w  r1, r0, #1
eor.w  r2, r5, r1
str    r1, [r4]
str    r2, [r6]
bx     lr
