ldr    r0, [r4]
cmp    r0, #0
it     eq
moveq  r1, #1
add.w  r2, r1, #1
