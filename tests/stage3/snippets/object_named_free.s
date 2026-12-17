@ an object may be called anything: here "free", the name Stage 3 used for the renamed unconstrained values, so the callee's r0 (unknown, any value) was renamed into the object's namespace and got its element range [0, 3]; object elements and unknown values now have separate namespaces (keys and Z3 names), so r1 = r0 is any value and no fault-free run is flagged (before: an unsound interval, and fault-free runs flagged)
@ stage1: --fault 0x08000006 --noalias
@ domain: {"objects": {"free": {"size": 4, "align": 4, "elements": {"type": "uint8", "range": [0, 3]}}}, "registers": {"r4": "free"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16, "outputs": {"registers": ["r1", "r2"]}}
@ stage3: --inputs 40
@ invariant: 0x08000006 r1 -2147483648 2147483647 0x0 0xffffffff 0x0=0x0 | r1 = r0
@ json: [iv['unknown_inputs'] for iv in d['invariants']] == [True]
@ campaign: [(c['golden_violated'], c['summary']['faulty'] > 0) for c in d['campaigns']] == [({}, True)]

push   {r4, lr}
bl     0x08000800
mov    r1, r0
ldrb   r2, [r4]
pop    {r4, pc}
