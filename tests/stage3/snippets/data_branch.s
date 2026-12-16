@ a branch on loaded data splits the path: each side's adds/subs has its own range and the relation to r1 its instruction computes
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 10]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ invariant: 0x08000000 r1 0 10 0x0 0xa 0x0=0x0
@ invariant: 0x08000006 r2 1 6 0x1 0x6 0x0=0x0 | r2 = r1 + 1
@ invariant: 0x0800000a r2 0 4 0x0 0x4 0x0=0x0 | r2 = r1 - 6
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
