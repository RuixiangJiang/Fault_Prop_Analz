@ corrupted target: the faulty run may land on target_b, which the golden run never runs
@ run: --fault 0x08000000
@ affected: 0x08000004 0x08000008 0x0800000a 0x0800000e 0x08000010 0x08000014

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
