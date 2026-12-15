@ the elements lie in [0, 100], so subs #200 always borrows (N set, C clear) and the converted add never carries (subs.w is 4 bytes)
@ stage1: --fault 0x08000000 --noalias
@ domain: {"objects": {"buf": {"size": 8, "align": 4, "elements": {"type": "uint32", "range": [0, 100]}}}, "registers": {"r0": "buf"}, "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0, "outputs": {"objects": ["buf"]}}
@ benign: 0x08000002 Nzcv
@ benign: 0x08000006 nzcv
@ campaign: d['checks']['ok'] and d['checks']['replayed'] == 2
@ campaign: d['campaigns'][0]['summary']['tpr'] > 0

ldr    r1, [r0]
subs   r2, r1, #200
add.w  r3, r1, #1
str    r3, [r0, #4]
str    r2, [r0]
bx     lr
