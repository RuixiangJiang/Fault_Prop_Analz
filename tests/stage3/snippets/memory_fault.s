@ memory data corruption: the load reads wrong data (memory keeps its value), the store writes wrong data; a value equal to the right one is not activated
@ stage1: --fault 0x08000000 --noalias
@ stage1: --fault 0x08000004 --noalias --model skip
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 9]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ stage3: --inputs 30 --fault-models memory-data
@ campaign: [c['targets'] for c in d['campaigns']] == [['read 0 (4 bytes, r1)'], ['write 0 (4 bytes)']]
@ campaign: all(c['summary']['detected_not_activated'] == 0 and c['summary']['activated'] == c['summary']['effects']['output-corrupt']['runs'] for c in d['campaigns'])
@ invariant: 0x08000000 r1 0 9 0x0 0x9 0x0=0x0
@ invariant: 0x08000002 r1 1 10 0x1 0xa 0x0=0x0

ldr    r1, [r0]
adds   r1, r1, #1
str    r1, [r0, #4]
bx     lr
