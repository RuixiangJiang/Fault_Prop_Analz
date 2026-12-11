@ registers free after the converted adds: r5 (written next), r12, lr (saved by push); r0-r3 may hold results and r4 is read next
@ stage1: --fault 0x08000002 --noalias
@ decision: 0x08000004 CONVERT
@ decision: 0x08000008 CONVERT
@ json: [m['free_regs_after'] for m in d['monitors']] == [['r5', 'r12', 'lr'], ['r4', 'r12', 'lr']]

push   {r4, r5, lr}
ldr    r0, [r1]
add.w  r4, r0, #1
add.w  r5, r4, #2
str    r5, [r1]
pop    {r4, r5, pc}
