@ a candidate inside an IT block is observed after the block, whether or not its slot ran: r2 = r1 + 1 for r1 < 5, else the 0 from movs
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ invariant: 0x08000000 r1 0 9 0x0 0x9 0x0=0x0
@ invariant: 0x08000008 r2 0 5 0x0 0x5 0x0=0x0

ldr    r1, [r0]
movs   r2, #0
cmp    r1, #5
it     lt
addlt.w r2, r1, #1
str    r2, [r0, #4]
bx     lr
