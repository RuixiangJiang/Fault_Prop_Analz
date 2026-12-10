@ checker: a call stub would overwrite the code
@ run: --fault 0x08000800
@ affected: 0x08000802 0x08000806
@ validate: --fault 0x08000800
@ verdict: UNSUPPORTED: external stub overlaps input code
@ random: UNSUPPORTED

0x08000800: ldr   r0, [r4]
0x08000802: bl    0x080007fe
0x08000806: add.w r1, r0, #1
