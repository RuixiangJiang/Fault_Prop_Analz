@ checker: the faulted pointer leaves RAM, the faulty run raises
@ run: --fault 0x08000000
@ affected: 0x08000002 0x08000004 0x08000008
@ validate: --fault 0x08000000 --init r4=0x20000100 --mem 0x20000100=0x20000200,0x20000200=5 --flip 0x80000000
@ verdict: Partial-trace trials:           1
@ verdict: Fault-induced exceptions:       1
@ verdict: PASS

ldr   r0, [r4]
ldr   r1, [r0]
add.w r2, r1, #1
add.w r3, r2, #1
