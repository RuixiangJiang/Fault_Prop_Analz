@ --scope region, but the region ends with a return to the caller: the flags are dead there (AAPCS), so the add converts and the checker does not compare the flags after the return, also when the caller's return address (lr at entry) is given
@ stage1: --fault 0x08000000 --scope region
@ decision: 0x08000002 CONVERT
@ validate: PASS
@ validate: PASS --init r4=0x20000000 --mem 0x20000000=0xffffffff
@ validate: PASS --init r4=0x20000000,lr=0x08000081 --mem 0x20000000=0xffffffff --nzcv none

ldr    r0, [r4]
add.w  r1, r0, #1
bx     lr
