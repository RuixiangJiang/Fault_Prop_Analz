@ ZR may survive the conditional external call and is read by beq
@ run: --fault 0x08000000
@ affected: 0x08000004 0x0800000a 0x0800000e 0x08000010
@ expect: mov.w r1, r0 -> movs.w: UNSAFE
@ expect: ZR is read by beq.n
@ json: d["instructions"][4]["flags_effective_read"] == ["OV"]
@ json: d["instructions"][4]["flags_may_write"] == ["NG", "ZR", "CY", "OV"]

ldr   r0, [r4]
cmp   r5, r6
mov.w r1, r0
it    vs
blvs  0x08000800
beq.n target
mov.w r2, #1
target:
nop
