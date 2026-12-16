@ an external call's result decides the branch (the review's example): movs r2, #1 runs only when the callee returns r1 != 0, and there r2 = 1
@ stage1: --fault 0x0800000e --noalias
@ domain: {"objects": {}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16, "outputs": {"registers": ["r2"]}}
@ invariant: 0x0800000e r2 1 1 0x1 0x1 0x0=0x0
@ json: [iv['unknown_inputs'] for iv in d['invariants']] == [True]

push   {r4, lr}
bl     0x08000800
cmp    r1, #0
bne.n  path_b
movs   r2, #0
b.n    done
path_b:
movs   r2, #1
done:
pop    {r4, pc}
