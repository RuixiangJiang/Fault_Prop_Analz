@ the review's restore case: flipping bit 2 of the pointer makes the store land at r0 + 4, outside the 8-byte-aligned 4-byte object but in the same page, where the ldr reads r2; every faulty run must start from the saved memory, or the run after it (bit 3) reads the stray word and looks faulty. r3 = r0 = the buffer's base: 8-byte aligned inside the memory; r2 is a load outside every object, any value
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {"buf": {"size": 4, "align": 8}}, "registers": {"r0": "buf", "r1": {"range": [1, 100]}}, "memory": [["0x20000000", "0x200007ff"]], "stack_bytes": 0, "outputs": {"registers": ["r2"]}}
@ stage3: --inputs 30
@ campaign: [(v['faulty'], v['runs']) for k, v in d['campaigns'][0]['summary']['per_fault'].items() if k == 'r3 flip bit 3'] == [(0, d['campaigns'][0]['summary']['inputs'])]
@ campaign: [v['faulty'] == v['runs'] for k, v in d['campaigns'][0]['summary']['per_fault'].items() if k == 'r3 flip bit 2'] == [True]
@ invariant: 0x08000000 r3 0x20000000 0x200007f8 0x20000000 0x200007f8 0x7=0x0 | r3 = r0
@ invariant: 0x08000006 r2 -0x80000000 0x7fffffff 0x0 0xffffffff 0x0=0x0

mov.w  r3, r0
str    r1, [r3]
ldr    r2, [r0, #4]
cmp    r2, #0
bx     lr
