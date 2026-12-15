@ the last instruction falls through past the end of the listing: Stage 3 stops
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0}
@ error: past the end of the listing

adds   r0, r0, #1
cmp    r0, #3
beq.n  done
adds   r0, r0, #2
done:
adds   r1, r0, #1
