ldr   r0, [r4]
cmp   r5, #0
it    eq
bleq  helper
add.w r1, r0, #1
b.n   done
helper:
mov.w r0, #0
bx    lr
done:
nop
