@ corrupted sp: an external callee reads its stack arguments through sp
@ run: --fault 0x08000000 --model regs --regs sp
@ affected: 0x08000002 0x08000006
@ validate: --fault 0x08000000 --model regs --regs sp --init sp=0x2001ff00 --mem 0x2001ff00=5,0x2001ff10=9 --flip 0x10 --stub 00987047
@ verdict: r0        5           9
@ verdict: PASS

nop
bl    0x08000800
add.w r4, r0, #1
