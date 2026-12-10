@ checker: moveq runs only in the golden run
@ run: --fault 0x08000000
@ affected: 0x08000002 0x08000006 0x08000008
@ validate: --fault 0x08000000 --init r4=0x20000100,r1=9 --mem 0x20000100=0
@ verdict: observed differ : ['0x8000002', '0x8000006', '0x8000008']
@ verdict: PASS

ldr    r0, [r4]
cmp    r0, #0
it     eq
moveq  r1, #1
add.w  r2, r1, #1
