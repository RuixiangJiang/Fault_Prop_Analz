@ addcs.w runs only when C is set on entry: the checker starts with every NZCV value, and with --nzcv 0 alone the converted instruction never runs
@ stage1: --fault 0x08000000
@ decision: 0x08000004 CONVERT
@ decision: 0x08000008 ALREADY
@ json: d['monitors'][0]['it_slot'] == 1 and d['monitors'][0]['slot_condition'] == 'cs' and not d['monitors'][0]['requires_it_rewrite']
@ validate: PASS
@ validate: PASS --nzcv 0
@ verdict: flags at entry: all 16 values
@ verdict: 1 of 1 patched instructions
@ verdict: 0 of 1 patched instructions; not run: 0x8000004

ldr    r0, [r4]
it     cs
addcs.w r1, r0, #1
cmp    r5, #0
nop
