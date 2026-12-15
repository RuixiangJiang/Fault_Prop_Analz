@ flag-setting instructions in every slot of an ITTTT CC block: each slot's carry decides whether the next ones run (r1 < 5: adds never carry, all slots run); r4 and r5 are callee-saved, so preserve.registers is empty; the unit test faults slots 1-3 and checks the hand-computed results
@ stage1: --fault 0x0800000c --noalias
@ domain: {"objects": {"buf": {"size": 20, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}, "preserve": {"registers": []}}
@ stage3: --inputs 30 --fault-models flag,computation,skip
@ benign: 0x08000002 nZcv,nZcV,nZCv,nZCV
@ benign: 0x08000004 nZcv,nZcV,nZCv,nZCV
@ benign: 0x08000006 nZcv,nZcV,nZCv,nZCV
@ benign: 0x08000008 nzCv,nZCv,Nzcv
@ benign: 0x0800000c nzcv
@ benign: 0x08000010 nzcv
@ benign: 0x08000014 nzcv
@ campaign: all(c['anchor'] == 0x0800000a for c in d['campaigns'])
@ campaign: [(c['summary']['per_fault']['flip C']['faulty'] == c['summary']['per_fault']['flip C']['runs'] > 0, c['summary']['per_fault']['flip N']['faulty']) for c in d['campaigns'] if c['model'] == 'flag'] == [(True, 0)]
@ campaign: [c['summary']['faulty'] == c['summary']['attempted'] for c in d['campaigns'] if c['model'] in ('computation', 'skip')] == [True, True]

ldr    r1, [r0]
movs   r3, #0
movs   r4, #0
movs   r5, #0
cmp    r1, #5
itttt  cc
addscc.w r2, r1, #1
addscc.w r3, r1, #2
addscc.w r4, r1, #3
movcc  r5, #7
str    r2, [r0, #4]
str    r3, [r0, #8]
str    r4, [r0, #12]
str    r5, [r0, #16]
bx     lr
