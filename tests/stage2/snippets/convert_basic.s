@ the add's flags are never read: converted in place, same size
@ stage1: --fault 0x08000000 --noalias
@ decision: 0x08000002 CONVERT
@ expect: Patched program (1 in place): PASS
@ json: d['patches'] == [{'addr': 0x08000002, 'addr_hex': '0x08000002', 'old_bytes': '00f10101', 'new_bytes': '10f10101', 'old_text': 'add.w r1, r0, #1', 'new_text': 'adds.w r1, r0, #1'}]

ldr    r0, [r4]
add.w  r1, r0, #1
str    r1, [r4, #4]
bx     lr
