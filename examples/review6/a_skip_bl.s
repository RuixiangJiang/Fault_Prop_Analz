bl    helper
after_call:
add.w r1, r0, #1
b.n   done
helper:
mov.w r0, #7
b.n   after_call
done:
nop
