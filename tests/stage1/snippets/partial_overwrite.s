@ strb overwrites byte 0 of the corrupted word with a clean value
@ run: --fault 0x08000000
@ affected: 0x08000002 0x0800000a 0x08000010

ldr   r0, [r1]
str   r0, [r4]
movs  r2, #0
strb  r2, [r4]
ldrb  r5, [r4]
ldrb  r6, [r4, #1]
add.w r7, r5, #1
add.w r8, r6, #1
