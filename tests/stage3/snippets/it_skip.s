@ the review's example: skipping the IT instruction makes movne.w r0, #1 (movsne.w after Stage 2) an ordinary instruction that always runs; the point after the block (keyed by its last slot) is recorded when control falls through the block's end whether or not the IT instruction ran, so cmp r0, #0 there sees r0 = 1
@ stage1: --fault 0x08000004 --noalias --model skip
@ domain: {"objects": {}, "registers": {}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"registers": ["r0"]}}
@ stage3: --inputs 20 --fault-models skip
@ invariant: 0x08000006 r0 0 0 0x0 0x0 0x0=0x0
@ json: [(p['key'], p['regs'], p['it']) for p in d['points']] == [(0x08000006, ['r0'], 0x08000004)]
@ campaign: [(s['attempted'], s['activated'], s['faulty'], s['tpr']) for s in (c['summary'] for c in d['campaigns'])] == [(20, 20, 20, 1.0)]
@ campaign: [d['campaigns'][0]['summary']['per_probe'][str(p['id'])]['tp'] for p in d['probes'] if p['lines'] == ['cmp r0, #0']] == [20]

movs   r0, #0
cmp    r0, #0
it     ne
movne.w r0, #1
bx     lr
