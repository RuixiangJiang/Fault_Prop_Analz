@ absolute exit location mem[0x20000000:4]
@ run: --fault 0x08000000
@ affected: 0x08000006
@ expect: memory: mem[0x20000000:4]
@ validate: --fault 0x08000000 --trials 40
@ verdict: PASS

ldr    r0, [r1]
mov.w  r4, #0x20000000
str    r0, [r4]
