@ the step budget inside a block run slot by slot is checked only for a slot that runs: with r3 = 0, ITE EQ runs moveq and skips movne, so a budget of exactly the IT instruction and moveq still completes the block (test_it_budget_false_slot); after the block r0 is r1 or r2, any value
@ stage1: --fault 0x08000004 --noalias
@ domain: {"objects": {}, "registers": {"r3": {"range": [0, 1]}}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"registers": ["r0"]}}
@ stage3: --inputs 20
@ invariant: 0x08000006 r0 -2147483648 2147483647 0x0 0xffffffff 0x0=0x0

cmp    r3, #0
ite    eq
moveq  r0, r1
movne  r0, r2
bx     lr
