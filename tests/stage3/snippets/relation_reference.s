@ the review's example: r0 = r1 with r1 any 32-bit value and r0 the output: r0 alone has no range, no known bit and no bit relation, but r0 = r1 holds; nothing reads r1 after the mov (none of its bits can reach the outputs), yet it is the reference that makes cmp r0, r1 the one probe with detection power, so the relation is kept (in both sets: every bit of r0 can reach the output) and catches every write-back fault (the movs's own flags are read by nothing: an original passive probe only)
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"registers": ["r0"]}}
@ invariant: 0x08000000 r0 -0x80000000 0x7fffffff 0x0 0xffffffff 0x0=0x0 | r0 = r1
@ json: [(p['what'], p['lines'], p['family'], p['check']) for p in d['probes'] if p['kind'] != 'flags'] == [('r0 = r1', ['cmp r0, r1'], 'both', 'bne')]
@ json: (d['points'][0]['output_bits']['r0'], d['points'][0]['output_bits']['r1']) == (0xffffffff, 0)
@ campaign: [(c['summary']['tpr'], c['summary']['fp'], c['summary']['faulty'] > 0) for c in d['campaigns']] == [(1.0, 0, True)]

mov    r0, r1
bx     lr
