@ an unreachable arithmetic fault site is not in S1 or the output
@ run: --fault 0x08000002
@ affected: none
@ json: d["S1"] == []
@ json: d["output"] == []
@ random: INCONCLUSIVE

b.n   done
add.w r0, r1, #1
done:
nop
