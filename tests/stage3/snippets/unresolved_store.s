@ a store through a register the domain does not describe could change anything: Stage 3 stops
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ error: store to

ldr    r1, [r0]
adds   r1, r1, #1
str    r1, [r2]
bx     lr
