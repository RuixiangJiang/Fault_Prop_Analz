@ mul.w -> muls is 2 bytes shorter: a nop keeps every address
@ stage1: --fault 0x08000000
@ decision: 0x08000002 CONVERT
@ expect: muls r0, r1
@ expect: 4->2 +nop
@ json: d['patches'][0]['new_bytes'] == '4843' + '00bf' and d['pads'] == [0x08000004]
@ json: [i['text'] for i in d['patched_instructions']][1:3] == ['muls r0, r1', 'nop']

ldr    r0, [r4]
mul.w  r0, r0, r1
str    r0, [r4]
bx     lr
