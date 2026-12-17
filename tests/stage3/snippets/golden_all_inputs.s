@ every sampled input's fault-free run is checked, also when it never runs the site: inputs with buf[0] >= 5 take the other path, which overwrites keep, an object the domain says is preserved; those inputs are not faulted, but their fault-free runs show the domain is wrong
@ stage1: --fault 0x08000006 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}, "keep": {"size": 4, "align": 4, "elements": {"type": "uint32", "range": [100, 200]}}}, "registers": {"r0": "buf", "r2": "keep"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}, "preserve": {"objects": ["keep"]}}
@ stage3: --inputs 20 --fault-models reg-writeback
@ invariant: 0x08000006 r1 1 5 0x1 0x5 0x0=0x0
@ campaign-error: preserve.objects: keep is changed by the fault-free run

ldr    r1, [r0]
cmp    r1, #5
bge.n  other
adds   r1, r1, #1
str    r1, [r0, #4]
bx     lr
other:
str    r1, [r2]
bx     lr
