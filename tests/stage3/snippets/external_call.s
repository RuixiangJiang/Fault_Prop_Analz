@ after an external call r0 is unknown: the set of the adds that uses it is complete but marked inexact, and its values are not replayed
@ stage1: --fault 0x08000002 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16}
@ benign: 0x08000004 nzcv
@ benign: 0x0800000a nzcv,Nzcv,NzcV,nZCv
@ expect: [inexact: depends on an unknown value]
@ json: [m['exact'] for m in d['monitors'] if m['addr'] == 0x0800000a] == [False]

push   {r4, lr}
ldr    r1, [r0]
adds   r2, r1, #1
bl     0x08001000
adds   r3, r0, #1
pop    {r4, pc}
