@ skipped branch closes a loop (start -> b.n done skipped -> add -> b.n start)
@ run: --fault 0x08000002 --model skip
@ affected: 0x08000000 0x08000004 0x08000008 0x0800000a 0x0800000c

start:
ldr   r4, [r0]
b.n   done
add.w r0, r0, #4
b.n   start
done:
ldr   r5, [r4]
add.w r6, r5, #1
