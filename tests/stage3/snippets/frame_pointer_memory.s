@ a stack address stored in an object reaches the callee through memory (r3 is cleared before the call): the word in buf can point into the frame, so Stage 3 stops
@ stage1: --fault 0x08000014 --noalias
@ stage3: --fault-models flag
@ domain: {"objects": {"buf": {"size": 8, "align": 4}}, "registers": {"r5": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16}
@ error: the word at buf + 4 can point into the caller's stack frame

push   {r4, lr}
sub    sp, #8
movs   r2, #0
str    r2, [sp]
add    r3, sp, #4
str    r3, [r5, #4]
movs   r3, #0
bl     0x08000800
ldr    r2, [sp]
cmp    r2, #0
add    sp, #8
pop    {r4, pc}
