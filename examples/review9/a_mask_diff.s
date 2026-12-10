ldr    r0, [r1]
bic.w  r2, r4, #1
add.w  r3, r4, #1
bic.w  r3, r3, #1
sub.w  r3, r3, r2
sub.w  r3, r3, #1
and.w  r6, r0, r3
add.w  r7, r6, #1
