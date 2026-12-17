@ two registers that depend on the same unknown value (the callee's r0): r1 = unknown and r2 = unknown + 1 both have unknown inputs; each register's walk over its terms has its own visited set, so the second does not skip the unknown the first already saw
@ stage1: --fault 0x08000006 --noalias
@ domain: {"objects": {}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16, "outputs": {"registers": ["r2"]}}
@ invariant: 0x08000006 r1 -2147483648 2147483647 0x0 0xffffffff 0x0=0x0 | r1 = r0
@ invariant: 0x08000008 r2 -2147483648 2147483647 0x0 0xffffffff 0x0=0x0 | r2 = r0 + 1; r2 = r1 + 1
@ json: [(iv['point'], iv['reg'], iv['unknown_inputs']) for iv in d['invariants']] == [(0x08000006, 'r1', True), (0x08000008, 'r2', True)]

push   {r4, lr}
bl     0x08000800
mov    r1, r0
adds   r2, r1, #1
pop    {r4, pc}
