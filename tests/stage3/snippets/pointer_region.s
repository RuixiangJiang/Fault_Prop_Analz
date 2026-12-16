@ pointer arithmetic around 0x80000000: buf + 16 crosses the signed wrap (any signed value) but is a narrow unsigned interval, and r2 = r0 + 16
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 1}}, "registers": {"r0": "buf"}, "memory": [["0x7fffff00", "0x800000ff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ invariant: 0x08000000 r2 -0x80000000 0x7fffffff 0x7fffff10 0x80000108 0x0=0x0 | r2 = r0 + 16
@ invariant: 0x08000004 r1 0 255 0x0 0xff 0x0=0x0
@ invariant: 0x08000008 r1 1 256 0x1 0x100 0x0=0x0

add.w  r2, r0, #16
ldrb   r1, [r2, #-16]
adds   r1, r1, #1
strb   r1, [r2, #-15]
bx     lr
