@ checker: a data fault on a call corrupts the callee's results
@ run: --fault 0x08000000
@ affected: 0x08000004 0x08000008
@ validate: --fault 0x08000000 --init r0=5,r1=3 --flip 1
@ verdict: r0        5           4
@ verdict: r1        6           7
@ verdict: r3        8           9
@ verdict: PASS

bl    0x08000800
add.w r2, r1, #1
add.w r3, r2, #1
