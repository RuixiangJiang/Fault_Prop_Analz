@ a counted loop: the post-indexed ldrb writes r1 (a byte) and r0 (buf + 1 .. buf + 4); the sum after pass i is at most 255 (i + 1)
@ stage1: --fault 0x08000004 --noalias
@ domain: {"objects": {"buf": {"size": 4, "align": 1, "elements": {"type": "uint8", "range": [0, 255]}}, "out": {"size": 4, "align": 4}}, "registers": {"r0": "buf", "r4": "out"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["out"]}, "preserve": {"objects": ["buf"]}}
@ invariant: 0x08000004 r0 0x20000001 0x20010000 0x20000001 0x20010000 0x0=0x0
@ invariant: 0x08000004 r1 0 255 0x0 0xff 0x0=0x0
@ invariant: 0x08000008 r2 0 1020 0x0 0x3fc 0x0=0x0
@ json: [p['executions'] for p in d['points'] if p['key'] == 0x08000008] == [4]

movs   r2, #0
movs   r3, #4
loop:
ldrb   r1, [r0], #1
adds   r2, r2, r1
subs   r3, r3, #1
bne.n  loop
str    r2, [r4]
bx     lr
