@ after an external call r0 is unknown: the set of the adds that uses it is complete but not exact (its values need the callee to return a particular r0), and they have no witness to replay
@ stage1: --fault 0x08000002 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16, "outputs": {"registers": ["r3"]}, "preserve": {"objects": ["buf"]}}
@ benign: 0x08000004 nzcv
@ benign: 0x0800000a nzcv,Nzcv,NzcV,nZCv
@ unconfirmed: 0x0800000a nzcv,Nzcv,NzcV,nZCv
@ expect: 2 complete, 1 exact
@ json: [m['exact'] for m in d['monitors'] if m['addr'] == 0x0800000a] == [False]

push   {r4, lr}
ldr    r1, [r0]
adds   r2, r1, #1
bl     0x08001000
adds   r3, r0, #1
pop    {r4, pc}
