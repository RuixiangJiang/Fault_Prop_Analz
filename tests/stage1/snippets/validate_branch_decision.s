@ checker: a branch deciding differently is observed
@ run: --fault 0x08000000
@ affected: 0x08000002 0x08000004 0x08000006
@ validate: --fault 0x08000000 --init r4=0x20000100 --mem 0x20000100=0
@ verdict: observed differ : ['0x8000002', '0x8000004', '0x8000006']
@ verdict: PASS

ldr   r0, [r4]
cmp   r0, #0
beq.n done
mov.w r1, #1
done:
nop
