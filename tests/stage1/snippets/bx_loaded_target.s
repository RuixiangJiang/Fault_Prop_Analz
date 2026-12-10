@ indirect jump through a target loaded from memory: may land anywhere
@ run: --fault 0x08000000
@ affected: 0x08000006 0x0800000a

ldr   r0, [r4]
ldr   r3, [r5]
bx    r3
target:
add.w r1, r0, #1
add.w r2, r1, #1
