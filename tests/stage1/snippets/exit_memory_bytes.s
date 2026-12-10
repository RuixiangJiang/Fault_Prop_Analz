@ str taints 4 bytes, strb clears byte 0: bytes 1-3 tainted at exit
@ run: --fault 0x08000000
@ affected: 0x08000002
@ expect: memory: mem[r4@in+0x1:3]
@ validate: --fault 0x08000000 --trials 40
@ verdict: r4 + 1
@ verdict: r4 + 2
@ verdict: r4 + 3
@ verdict: PASS

ldr   r0, [r1]
str   r0, [r4]
movs  r0, #0
strb  r0, [r4]
