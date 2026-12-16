@ the domain's outputs and preserved registers are live at the return: r12 is an output, so no probe may use it as scratch (AAPCS liveness would call it dead there), while r0-r3, not outputs, are free once used
@ stage1: --fault 0x08000004 --noalias
@ domain: {"objects": {"out": {"size": 4, "align": 4}}, "registers": {"r0": {"range": [0, 10]}, "r3": "out"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["out"], "registers": ["r12"]}}
@ invariant: 0x08000004 r1 1 11 0x1 0xb 0x0=0x0 | r1 = r0 + 1
@ invariant: 0x08000008 r2 2 22 0x2 0x16 0x1=0x0 | r2 = (r0 << 1) + 2; r2 = (r1 << 1)
@ json: [(p['key'], p['free_regs']) for p in d['points']] == [(0x08000004, ['r0', 'r2']), (0x08000008, ['r0', 'r1'])]
@ json: all('r12' not in p['scratch'] for p in d['probes']) and any(p['scratch'] for p in d['probes'])

mov.w  r12, #7
add.w  r1, r0, #1
add.w  r2, r1, r1
str    r2, [r3]
bx     lr
