@ a random campaign (no sweep: the site also reads r1, an input register that is no element) over a loop that runs the site 32 times: every input faults the execution faulted least often so far, ties at random, so 8 inputs fault 8 different executions anywhere in 0-31 (k = t mod 32 used to give always 0-7) and 64 inputs fault each one exactly twice (test_random_campaign_executions); r12 = a[i] + r1 is any value, so there is no probe
@ stage1: --fault 0x08000006 --noalias
@ domain: {"objects": {"a": {"size": 32, "align": 4, "elements": {"type": "uint8", "range": [0, 255]}}, "out": {"size": 32, "align": 4}}, "registers": {"r0": "a", "r2": "out"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["out"]}}
@ stage3: --inputs 8
@ invariant: 0x08000006 r12 -2147483648 2147483647 0x0 0xffffffff 0x0=0x0
@ campaign: [c['coverage'] for c in d['campaigns']] == [{'mode': 'random', 'executions_observed': 32, 'executions_covered': 8, 'per_execution_min': 0, 'per_execution_max': 1}]
@ campaign: sorted({r[1] for r in d['campaigns'][0]['runs']}) != list(range(8)) and len({r[1] for r in d['campaigns'][0]['runs']}) == 8

movs   r3, #0
loop:
ldrb.w r12, [r0, r3]
add.w  r12, r12, r1
strb.w r12, [r2, r3]
adds   r3, r3, #1
cmp    r3, #32
bne.n  loop
bx     lr
