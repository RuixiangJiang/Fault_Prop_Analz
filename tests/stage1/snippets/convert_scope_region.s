@ --scope region: flags may be live where control leaves the region
@ run: --fault 0x08000002 --scope region --region 0x08000002:0x08000004
@ affected: 0x08000004
@ expect: NG may be live at region exit
@ expect: ZR may be live at region exit

cmp   r5, #0
ldr   r0, [r4]
mov.w r1, r0
beq.n target
mov.w r2, #1
target:
nop
