@ only bits 2 and 7 of r2 = r1 << 2 reach the output (and #0x84): the mask has holes, so the probes check r2 & 0x84 exactly (0 or 4: bit 7 must be 0), and the relation to r1 on those two bits; the mask's span (bits 2-7) would also check bits 3-6, whose write-back flips leave the output right. Every faulty run is caught by the output-sensitive probes with no false alarm; the original probes (the whole range [0, 12], bits 0-1, the whole relation) flag flips the output does not see
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {}, "registers": {"r1": {"range": [0, 3]}}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"registers": ["r0"]}}
@ invariant: 0x08000000 r2 0 12 0x0 0xc 0x3=0x0 | r2 = (r1 << 2)
@ invariant: 0x08000004 r0 0 4 0x0 0x4 0x3=0x0
@ json: [(iv['output_mask'], iv['projection'] and (iv['projection']['mode'], iv['projection']['expr'], iv['projection']['signed'], iv['projection']['unsigned'])) for iv in d['invariants']] == [(0x84, ('exact', '(r2 & 0x84)', [0, 4], [0, 4])), (0xffffffff, None)]
@ json: [(p['what'], p['lines']) for p in d['probes'] if p['family'] == 'projected' and p['kind'] != 'relation'][:1] == [('(r2 & 0x84) in [0, 4]', ['and.w r0, r2, #0x84', 'cmp r0, #4'])]
@ json: [p['lines'] for p in d['probes'] if p['family'] == 'projected' and p['kind'] == 'relation'] == [['lsl.w r0, r1, #2', 'eor.w r0, r0, r2', 'tst r0, #0x84']]
@ campaign: [(b['projected']['tpr'], b['projected']['fp'], b['original']['tpr'], b['original']['fp'] > 0) for b in (c['summary']['by_family'] for c in d['campaigns'])] == [(1.0, 0, 1.0, True)]
@ campaign: [k for k, v in d['campaigns'][0]['summary']['per_fault'].items() if k.startswith('r2 flip') and v['faulty']] == ['r2 flip bit 2', 'r2 flip bit 7']

lsl.w  r2, r1, #2
and    r0, r2, #0x84
bx     lr
