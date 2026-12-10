@ conditional call into the snippet: when it is not taken, add.w reads the faulted r0
@ run: --fault 0x08000000
@ affected: 0x08000006 0x0800000a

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
