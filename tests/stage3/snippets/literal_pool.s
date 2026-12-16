@ a pc-relative load from a literal pool: Stage 1 keeps no data words, so the value is unknown and Stage 3 stops (compile with -mslow-flash-data or -mpure-code)
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {}, "registers": {"r1": {"range": [0, 100]}}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"registers": ["r0"]}}
@ error: a literal pool

adds   r0, r1, #1
ldr    r2, =0x7fe001
ands   r0, r0, r2
bx     lr
