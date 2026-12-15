@ a converted instruction inside an IT block is recorded only when its condition holds (r1 < 5)
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ benign: 0x08000002 nZcv,nZcV,nZCv,nZCV
@ benign: 0x08000004 Nzcv,nZCv,nzCv
@ benign: 0x08000008 nzcv

ldr    r1, [r0]
movs   r2, #0
cmp    r1, #5
it     lt
addlt.w r2, r1, #1
str    r2, [r0, #4]
bx     lr
