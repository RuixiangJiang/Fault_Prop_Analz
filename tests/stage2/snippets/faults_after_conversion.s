@ every safe instruction is converted, also A, which no fault reaches with F2 alone; the converted program is then analysed per fault (F2 skips the cmp, so bne reads the flags of adds A there)
@ stage1: --fault 0x08000000
@ stage1: --fault 0x08000006 --model skip
@ decision: 0x08000002 CONVERT
@ decision: 0x08000006 ALREADY
@ decision: 0x0800000a CONVERT
@ json: [c['s1_candidate'] for c in d['decisions']] == [True, True, True]
@ json: sorted(d['monitors'][2]['observed']) == ['0x8000000:data', '0x8000006:skip']
@ json: [f['label'] for f in d['faults']] == ['0x8000000:data', '0x8000006:skip']

ldr    r0, [r4]
add.w  r1, r0, #1
cmp    r5, #0
bne.n  done
add.w  r2, r1, #1
done:
nop
