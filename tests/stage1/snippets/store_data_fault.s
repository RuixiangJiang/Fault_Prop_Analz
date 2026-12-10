@ data fault on a store corrupts the stored word
@ run: --fault 0x08000000
@ affected: 0x08000002 0x08000004

str   r0, [r4]
ldr   r1, [r4]
add.w r2, r1, #1
