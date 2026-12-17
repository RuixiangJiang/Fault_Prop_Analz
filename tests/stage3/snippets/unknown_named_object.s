@ an object called unknownBuffer without elements: its bytes are unknownBuffer.byte<k>, which the name test (starts with unknown, no "[") took for unknown values such as an external call's result; unknown values are now told by provenance (the names SymExec.fresh() makes, kept in the symbolic result), so r1 does not depend on unknown inputs
@ stage1: --fault 0x08000002 --noalias
@ domain: {"objects": {"unknownBuffer": {"size": 4, "align": 4}, "out": {"size": 4, "align": 4}}, "registers": {"r0": "unknownBuffer", "r2": "out"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["out"]}}
@ invariant: 0x08000002 r1 -2147483648 2147483647 0x0 0xffffffff 0x0=0x0
@ json: [iv['unknown_inputs'] for iv in d['invariants']] == [False]

ldr    r1, [r0]
adds   r1, r1, #1
str    r1, [r2]
bx     lr
