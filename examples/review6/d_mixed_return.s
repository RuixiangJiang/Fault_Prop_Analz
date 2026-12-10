ldr   r3, [r7]
blx   r3
after_call:
add.w r2, r0, #1
b.n   done
helper:
push  {lr}
str   r6, [r5]
ldr   r0, [r4]
pop   {pc}
done:
nop
