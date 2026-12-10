@ call into the snippet: the callee body is analysed, bx lr returns to the call site
@ run: --fault 0x08000000
@ affected: 0x08000002 0x08000008 0x0800000c

ldr   r0, [r4]
bl    helper
b.n   done
helper:
add.w r1, r0, #1
add.w r2, r1, #1
bx    lr
done:
nop
