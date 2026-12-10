@ [r4, #-2] is r4 + 0xfffffffe: a 4-byte store there covers the byte at [r4]
@ run: --fault 0x08000000
@ affected: 0x08000002 0x08000006 0x08000008

ldr   r0, [r1]
str.w r0, [r4, #-2]
ldrb  r2, [r4]
add.w r3, r2, #1
