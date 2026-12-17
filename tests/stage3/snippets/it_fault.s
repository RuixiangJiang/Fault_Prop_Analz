@ the fault site is the first slot of an ITE block: its point is after the block (r2 = r1 + 1 for r1 < 5, else 9); the runs stop at the IT instruction, a skip turns the slot into a NOP (the else slot stays conditional), register corruptions are written inside the block; inputs with r1 >= 5 never run the site: their fault-free runs are checked too, but they are not faulted
@ stage1: --fault 0x08000008 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ stage3: --inputs 40 --fault-models skip,reg-writeback,computation
@ campaign: all(c['anchor'] == 0x08000006 for c in d['campaigns'])
@ campaign: [c['summary']['effects']['output-corrupt']['runs'] for c in d['campaigns'] if c['model'] == 'skip'] == [d['campaigns'][0]['summary']['attempted']]
@ campaign: all(c['summary']['inputs_without_site'] > 0 for c in d['campaigns'])
@ campaign: all(c['golden_checked'] == 40 and c['golden_runs'] + c['inputs_without_site'] == 40 for c in d['campaigns'])
@ invariant: 0x0800000c r2 1 9 0x1 0x9 0x0=0x0
@ json: [(p['key'], p['it'], p['insns']) for p in d['points']] == [(0x0800000c, 0x08000006, [0x08000008])]

ldr    r1, [r0]
movs   r3, #9
cmp    r1, #5
ite    lt
addlt.w r2, r1, #1
movge  r2, r3
str    r2, [r0, #4]
bx     lr
