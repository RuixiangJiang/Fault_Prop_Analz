@ effect classes: any change of the loop count hangs or changes the output; corrupting r0 crashes or misses the output; corrupting r5 (callee-saved) is a side effect with the output right, so it counts as fault-free; skipping bx lr leaves the listing (exit-error); no corruption here is ineffective
@ stage1: --fault 0x08000000 --noalias
@ stage1: --fault 0x08000000 --noalias --model regs --regs r0,r5
@ stage1: --fault 0x0800000a --noalias --model skip
@ domain: {"objects": {"out": {"size": 4, "align": 4}}, "registers": {"r0": "out"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["out"]}}
@ stage3: --inputs 6 --max-steps 3000
@ benign: 0x08000000 nzcv,nzcV,nzCv,nzCV
@ benign: 0x08000002 nzcv,Nzcv,NzcV,nZCv
@ benign: 0x08000004 nzCv,nZCv
@ campaign: [sorted(e for e, v in c['summary']['effects'].items() if v['runs']) for c in d['campaigns']] == [['hang', 'output-corrupt'], ['crash', 'output-corrupt', 'side-effect-corrupt'], ['exit-error']]
@ campaign: [c['model'] for c in d['campaigns']] == ['reg-writeback', 'reg-file', 'skip']
@ campaign: all(c['summary']['correct_output'] == c['summary']['effects']['side-effect-corrupt']['runs'] + c['summary']['effects']['ineffective']['runs'] for c in d['campaigns'])
@ campaign: [c['summary']['faulty'] == c['summary']['attempted'] for c in d['campaigns']] == [True, False, True]
@ campaign: [r[8] for r in d['campaigns'][1]['runs'] if r[7] == 'side-effect-corrupt'] == [0] * d['campaigns'][1]['summary']['effects']['side-effect-corrupt']['runs']

movs   r3, #4
loop:
adds   r2, r2, #1
subs   r3, r3, #1
bne.n  loop
str    r2, [r0]
bx     lr
