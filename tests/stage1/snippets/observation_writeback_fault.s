@ register write-back fault: the fault site's own flags stay correct
@ run: --fault-index 0 --model regs --regs r0
@ affected: 0x08000004
@ json: 0 not in d["S1_observation"]
@ json: 1 in d["S1_observation"]

add.w r0, r1, #1
add.w r2, r0, #1
cmp   r5, #0
nop
