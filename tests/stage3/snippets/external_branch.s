@ an external call's result decides the branch (the review's example): every value of cmp and of both movs depends on what the callee returns in r1, so the sets are complete but not exact
@ stage1: --fault 0x0800000e --noalias
@ domain: {"objects": {}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16, "outputs": {"registers": ["r2"]}}
@ benign: 0x08000006 nzCv,nZCv,NzCv
@ benign: 0x0800000a nZCv
@ benign: 0x0800000e nzCv
@ unconfirmed: 0x08000006 nzCv,nZCv,NzCv
@ unconfirmed: 0x0800000a nZCv
@ unconfirmed: 0x0800000e nzCv
@ json: not any(m['exact'] for m in d['monitors']) and all(m['complete'] for m in d['monitors'])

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
