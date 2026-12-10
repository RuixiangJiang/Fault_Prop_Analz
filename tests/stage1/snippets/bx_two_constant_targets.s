@ indirect jump with two constant targets after a join
@ run: --fault 0x08000000
@ affected: 0x08000016 0x0800001c

ldr   r0, [r4]
cmp   r5, #0
beq.n select_b
adr.w r3, target_a
b.n   dispatch
select_b:
adr.w r3, target_b
dispatch:
orr.w r3, r3, #1
bx    r3
target_a:
add.w r1, r0, #1
b.n   done
target_b:
add.w r2, r0, #2
done:
nop
