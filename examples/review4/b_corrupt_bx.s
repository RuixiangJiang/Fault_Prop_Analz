adr.w r3, target_a
orr.w r3, r3, #1
bx    r3
target_a:
mov.w r1, #10
b.n   done
target_b:
mov.w r2, #20
done:
add.w r4, r2, #1
