@ the elements lie in [0, 100], so subs #200 gives [-200, -100] and the add [1, 101]; at the add both r1 and r2 relate to r3 (one relation per other register). A write-back fault on the loaded r1 reaches r2 and r3 consistently (the relations still hold): only the range [0, 100] catches it, every flip of bit 7 and above and r1 = 0xffffffff
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 100]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ invariant: 0x08000000 r1 0 100 0x0 0x64 0x0=0x0
@ invariant: 0x08000002 r2 -200 -100 0xffffff38 0xffffff9c 0x0=0x0 | r2 = r1 - 200
@ invariant: 0x08000006 r3 1 101 0x1 0x65 0x0=0x0 | r3 = r1 + 1; r3 = r2 + 201
@ campaign: [k for k, v in d['campaigns'][0]['summary']['per_fault'].items() if v['tp'] == v['runs']] == [f'r1 flip bit {b}' for b in range(7, 32)] + ['r1 = 0xffffffff']

ldr    r1, [r0]
subs   r2, r1, #200
add.w  r3, r1, #1
str    r3, [r0, #4]
str    r2, [r0]
bx     lr
