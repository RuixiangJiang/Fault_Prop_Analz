@ with one stack argument (call_stack_args 1) the callee owns the word at sp and may write it: the local read back after the call is unknown, the cmp's set is complete but not exact
@ stage1: --fault 0x08000012 --noalias
@ domain: {"objects": {}, "registers": {"r1": {"range": [256, 4096]}}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16, "call_stack_args": 1, "outputs": {"registers": ["r2"]}}
@ stage3: --inputs 20 --fault-models flag
@ benign: 0x08000004 nZcv,nZcV,nZCv,nZCV
@ benign: 0x08000008 nzcv
@ benign: 0x08000012 nzCv,nZCv,NzCv
@ unconfirmed: 0x08000012 nzCv,nZCv,NzCv

push   {r4, lr}
sub    sp, #8
movs   r2, #0
str    r2, [sp]
add.w  r0, sp, r1
bl     0x08000800
ldr    r2, [sp]
cmp    r2, #0
add    sp, #8
pop    {r4, pc}
