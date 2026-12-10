@ bx to lr + 16 is no return to the caller: the target is unknown, target: may run
@ run: --fault 0x08000000
@ affected: 0x08000008

ldr    r0, [r4]
add.w  r3, lr, #16
bx     r3
target:
add.w  r1, r0, #1
