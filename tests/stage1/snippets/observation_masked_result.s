@ and.w with r2 = 0: result clean (not propagated), ANDS.W C from r0 (observed)
@ run: --fault 0x08000000
@ affected: none
@ expect: 0 by propagation
@ expect: 1 by observation
@ json: d["S1_observation"] == [2]
@ json: d["instructions"][2]["s1_observation"]["flags"] == ["CY"]

ldr    r0, [r4]
mov.w  r2, #0
and.w  r1, r2, r0, lsl #1
cmp    r5, #0
nop
