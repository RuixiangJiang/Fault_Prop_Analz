@ checker: code where the default call stub used to go
@ run: --fault 0x08000800
@ affected: 0x08000802 0x08000806
@ validate: --fault 0x08000800 --trials 20
@ verdict: observed differ : ['0x8000802', '0x8000806']
@ verdict: PASS

0x08000800: ldr   r0, [r4]
0x08000802: add.w r1, r0, #1
0x08000806: add.w r2, r1, #1
