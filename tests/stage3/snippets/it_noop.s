@ skipping the first slot of an ITT block changes nothing when r3 already is 7: the state right after it equals the fault-free one (the slot-by-slot run reports the program's next pc, not the trampoline's), so the run is not activated
@ stage1: --fault 0x0800000a --noalias --model skip
@ domain: {"objects": {"buf": {"size": 12, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ invariant: 0x0800000c r3 7 7 0x7 0x7 0x0=0x0
@ campaign: [(s['attempted'] > 0, s['injected'] == s['attempted'], s['activated'], s['faulty']) for s in (c['summary'] for c in d['campaigns'])] == [(True, True, 0, 0)]

ldr    r1, [r0]
movs   r3, #7
movs   r2, #0
cmp    r1, #5
itt    lt
movlt  r3, #7
addlt  r2, r1, #1
str    r2, [r0, #4]
str    r3, [r0, #8]
bx     lr
