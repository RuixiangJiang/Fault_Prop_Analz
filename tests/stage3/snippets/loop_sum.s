@ a counted loop: the counter's subs shows Z only on the last pass; movs keeps C and V from the entry, so it shows all four combinations
@ stage1: --fault 0x08000004 --noalias
@ domain: {"objects": {"buf": {"size": 4, "align": 1, "elements": {"type": "uint8", "range": [0, 255]}}, "out": {"size": 4, "align": 4}}, "registers": {"r0": "buf", "r4": "out"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["out"]}, "preserve": {"objects": ["buf"]}}
@ benign: 0x08000000 nZcv,nZcV,nZCv,nZCV
@ benign: 0x08000002 nzcv,nzcV,nzCv,nzCV
@ benign: 0x08000008 nzcv,nZcv
@ benign: 0x0800000a nzCv,nZCv
@ json: [m['executions'] for m in d['monitors'] if m['addr'] == 0x0800000a] == [4]

movs   r2, #0
movs   r3, #4
loop:
ldrb   r1, [r0], #1
adds   r2, r2, r1
subs   r3, r3, #1
bne.n  loop
str    r2, [r4]
bx     lr
