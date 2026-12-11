@ monitor points inside a 4-slot IT block: an instruction inserted after slot 2 needs the IT block rewritten, one after slot 4 does not (the chosen state, r0 = -1, runs all four slots)
@ stage1: --fault 0x08000000
@ decision: 0x08000002 ALREADY
@ decision: 0x08000006 UNSAFE
@ decision: 0x0800000a ALREADY
@ decision: 0x0800000e UNSAFE
@ decision: 0x08000012 CONVERT
@ expect: [IT slot 2/4, insertion needs the IT rewritten]
@ json: {k: d['monitors'][1][k] for k in ('in_it_block', 'it_address', 'it_condition', 'it_slot', 'it_length', 'slot_condition', 'requires_it_rewrite')} == {'in_it_block': True, 'it_address': 0x08000004, 'it_condition': 'eq', 'it_slot': 2, 'it_length': 4, 'slot_condition': 'eq', 'requires_it_rewrite': True}
@ json: (d['monitors'][2]['it_slot'], d['monitors'][2]['requires_it_rewrite'], d['monitors'][0]['in_it_block']) == (4, False, False)
@ validate: PASS
@ validate: PASS --init r4=0x20000000,r5=0,r7=0x20000100 --mem 0x20000000=0xffffffff
@ verdict: 1 of 1 patched instructions
@ verdict: 3 of 3 monitor points

ldr      r0, [r4]
cmp      r5, #0
itttt    eq
moveq.w  r1, r0
addseq.w r2, r1, #1
subeq.w  r3, r2, #1
addeq.w  r6, r3, #1
str      r6, [r7]
bx       lr
