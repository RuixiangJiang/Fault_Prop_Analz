@ --candidates-only: only the Stage-1 candidates of the given fault (F2 skips the cmp) are decided; the add before the cmp is left as it is
@ stage1: --fault 0x08000006 --model skip
@ stage2: --candidates-only
@ decision: 0x08000006 ALREADY
@ decision: 0x0800000a CONVERT
@ expect: decided     : 2 Stage-1 candidates (1 CONVERT, 1 ALREADY)
@ json: d['candidates_only'] and 0x08000002 not in [c['addr'] for c in d['decisions']]

ldr    r0, [r4]
add.w  r1, r0, #1
cmp    r5, #0
bne.n  done
add.w  r2, r1, #1
done:
nop
