@ skipped call into the snippet: helper does not run, so r0 is not 7
@ run: --fault 0x08000000 --model skip
@ affected: 0x08000004 0x0800000a 0x0800000e

bl    helper
after_call:
add.w r1, r0, #1
b.n   done
helper:
mov.w r0, #7
b.n   after_call
done:
nop
