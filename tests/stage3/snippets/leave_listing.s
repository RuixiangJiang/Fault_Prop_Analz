@ a conditional branch to code outside the listing (one side of a split path) is not followed: Stage 3 stops instead of ending the path there
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0}
@ error: control goes to 0x8000800, outside the listing

adds   r0, r0, #1
cmp    r0, #3
beq.w  0x08000800
bx     lr
