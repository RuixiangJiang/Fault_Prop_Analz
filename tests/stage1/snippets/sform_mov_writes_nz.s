@ mov -> movs writes N and Z only, so bcs (C) is unaffected
@ run: --fault 0x08000000
@ affected: 0x08000004
@ expect: mov r1, r0 -> movs: SAFE
@ expect: newly written flags: NG, ZR

ldr   r0, [r4]
cmp   r5, #0
mov   r1, r0
bcs.n target
mov.w r2, #1
target:
nop
