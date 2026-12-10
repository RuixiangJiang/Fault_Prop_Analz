@ checker: a skipped IT shows only in the predicated instructions
@ run: --fault 0x08000002 --model skip
@ affected: 0x08000004 0x08000006 0x08000008
@ validate: --fault 0x08000002 --model skip --init r0=0,r1=9,r2=7
@ verdict: Fully comparable trials:        1
@ verdict: PASS

cmp    r0, #0
it     eq
moveq.n r1, #1
beq.n  done
mov.w  r2, #1
done:
nop
