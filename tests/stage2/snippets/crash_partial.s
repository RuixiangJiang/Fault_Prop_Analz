@ every run raises an exception at the load from address 0: the trials are partial, the add after the load never runs, and the checker does not report PASS
@ stage1: --fault 0x08000000
@ decision: 0x08000002 CONVERT
@ decision: 0x08000006 CONVERT
@ decision: 0x0800000c CONVERT
@ validate: INCONCLUSIVE
@ verdict: Completed equivalent trials:      0
@ verdict: only in partial trials: 0x8000002, 0x8000006

ldr    r0, [r4]
add.w  r1, r0, #1
mov.w  r3, #0
ldr    r2, [r3]
add.w  r5, r1, #1
