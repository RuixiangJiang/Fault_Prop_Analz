@ a call that runs or not depending on a corrupted branch may write any memory
@ run: --fault 0x08000000
@ affected: 0x08000002 0x08000004 0x08000006 0x0800000a 0x0800000e

ldr    r4, [r0]
cmp    r4, #0
beq.n  join
bl     0x08000800
join:
ldr.w  r5, [r8]
add.w  r6, r5, #1
