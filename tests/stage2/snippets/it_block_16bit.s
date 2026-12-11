@ a 16-bit instruction inside an IT block does not set flags; its s-form needs the 32-bit encoding: REASSEMBLE
@ stage1: --fault 0x08000000
@ decision: 0x08000002 ALREADY
@ decision: 0x08000006 REASSEMBLE
@ json: d['patches'] == [] and d['reassemble'][0]['s_form'] == 'addshi.w r6, r6, r0' and d['reassemble'][0]['new_size'] == 4

ldr     r0, [r4]
cmp     r0, #5
it      hi
addhi   r6, r6, r0
str     r6, [r4]
bx      lr
