@ the faulted instruction cannot run: nothing is affected
@ run: --fault 0x08000002
@ affected: none
@ random: INCONCLUSIVE

b.n   done
dead:
ldr   r0, [r4]
done:
add.w r1, r0, #1
