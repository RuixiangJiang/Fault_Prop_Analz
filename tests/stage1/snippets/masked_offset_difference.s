@ ((r4 + 1) & ~1) - (r4 & ~1) - 1 is -1 (r4 even) or 1 (r4 odd), never 0: same roots do not make masked values comparable by offset
@ run: --fault 0x08000000
@ affected: 0x08000016 0x0800001a

ldr    r0, [r1]
bic.w  r2, r4, #1
add.w  r3, r4, #1
bic.w  r3, r3, #1
sub.w  r3, r3, r2
sub.w  r3, r3, #1
and.w  r6, r0, r3
add.w  r7, r6, #1
