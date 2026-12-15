@ a branch on loaded data splits the path: each side has its own monitor, and cmp shows all three orders of r1 and 5
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 10]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ benign: 0x08000002 Nzcv,nZCv,nzCv
@ benign: 0x08000006 nzcv
@ benign: 0x0800000a nZCv,nzCv
@ json: d['symbolic']['paths'] == 2

ldr    r1, [r0]
cmp    r1, #5
bgt.n  big
adds   r2, r1, #1
b.n    done
big:
subs   r2, r1, #6
done:
str    r2, [r0, #4]
bx     lr
