@ a fault site that never runs affects nothing
@ run: --fault 0x08000002
@ affected: none
@ validate: --fault 0x08000002 --trials 10
@ verdict: INCONCLUSIVE
@ random: INCONCLUSIVE

b.n done
ldr r0, [r4]
done:
nop
