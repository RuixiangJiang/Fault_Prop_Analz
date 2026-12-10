@ checker: two call stubs 2 bytes apart
@ run: --fault 0x08000000
@ affected: 0x08000002 0x08000006 0x0800000a
@ validate: --fault 0x08000000
@ verdict: UNSUPPORTED: external stubs overlap each other
@ random: UNSUPPORTED

ldr   r0, [r4]
bl    0x08000800
bl    0x08000802
add.w r1, r0, #1
