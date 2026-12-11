@ add r8, r0 has no 16-bit flag-setting form: adds.w is longer and needs reassembly; mov r1, r0 -> movs keeps its size
@ stage1: --fault 0x08000000
@ decision: 0x08000002 REASSEMBLE
@ decision: 0x08000004 CONVERT
@ expect: adds.w r8, r8, r0 is 4 bytes, the original 2
@ json: d['reassemble'] == [{'addr': 0x08000002, 'addr_hex': '0x08000002', 'text': 'add r8, r0', 's_form': 'adds.w r8, r8, r0', 'old_size': 2, 'new_size': 4}]

ldr    r0, [r4]
add    r8, r0
mov    r1, r0
str    r1, [r4]
str    r8, [r4, #4]
bx     lr
