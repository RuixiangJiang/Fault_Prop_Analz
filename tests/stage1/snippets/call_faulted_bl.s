@ data fault on bl: the corrupted lr reaches the callee and its bx lr
@ run: --fault 0x08000000
@ affected: 0x08000004 0x08000006 0x08000008 0x0800000c 0x0800000e
@ json: d["instructions"][4]["why"]["decision_tainted"]

bl    helper
b.n   done
helper:
mov   r1, lr
add.w r2, r1, #1
bx    lr
done:
nop
