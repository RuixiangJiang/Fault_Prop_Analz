@ memory data corruption at pop {r4, pc}: the word that goes to r4 is faulted (the caller gets a wrong r4: a side effect, no faulty output), the word that goes to pc is not (control-flow corruption is not supported); the slice is seeded with the same register, r4, and the return itself cannot be followed by a probe
@ stage1: --fault 0x08000008 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16, "outputs": {"objects": ["buf"]}}
@ stage3: --inputs 10 --fault-models memory-data
@ json: [(u['addr'], u['reason']) for u in d['unobserved']] == [(0x08000008, 'a return (writes pc)')]
@ campaign: [c['targets'] for c in d['campaigns']] == [['read 0 (4 bytes, r4)', 'read 1 (4 bytes, pc: not faulted, control-flow corruption is not supported)']]
@ campaign: [(s['attempted'], s['faulty'], s['effects']['side-effect-corrupt']['runs']) for s in (c['summary'] for c in d['campaigns'])] == [(340, 0, 340)]

push   {r4, lr}
ldr    r4, [r0]
adds   r4, r4, #1
str    r4, [r0, #4]
pop    {r4, pc}
