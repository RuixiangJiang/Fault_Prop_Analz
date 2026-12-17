@ the fault site 0x08000000 is reachable only from the first instruction, which is not an entry of the function analysed (--entry 0x08000004): Stage 3 enters the slices at --entry alone (Stage 1's exclusive_entries), so the site has no slice and no point; with the first instruction an entry too it was a point that never executes from --entry
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ stage3: --entry 0x08000004 --inputs 20
@ json: d['points'] == [] and [n for n in d['notes'] if 'not reachable' in n] == ['fault 0x8000000:data:noalias, reg-writeback: the site is not reachable from the entry 0x8000004, no slice']
@ campaign-error: fault site 0x8000000 executes for none of the 20 inputs

movs   r0, #1
bx     lr
ldr    r1, [r0]
adds   r1, r1, #1
str    r1, [r0, #4]
bx     lr
