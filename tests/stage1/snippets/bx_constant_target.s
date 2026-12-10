@ indirect jump to a constant target inside the snippet
@ run: --fault 0x08000000
@ affected: 0x0800000c 0x08000010

ldr   r0, [r4]
adr.w r3, target
orr.w r3, r3, #1
bx    r3
target:
add.w r1, r0, #1
add.w r2, r1, #1
