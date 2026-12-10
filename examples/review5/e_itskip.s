cmp    r0, #0
it     eq
moveq.n r1, #1
beq.n  done
mov.w  r2, #1
done:
nop
