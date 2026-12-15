@ pointer arithmetic depends on where the buffer lies: around 0x80000000, buf + 16 is positive, overflows into the negative range, or is negative
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 1}}, "registers": {"r0": "buf"}, "memory": [["0x7fffff00", "0x800000ff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ benign: 0x08000000 nzcv,NzcV,Nzcv
@ benign: 0x08000008 nzcv

add.w  r2, r0, #16
ldrb   r1, [r2, #-16]
adds   r1, r1, #1
strb   r1, [r2, #-15]
bx     lr
