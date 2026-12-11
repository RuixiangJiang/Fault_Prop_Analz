@ the fault site is reachable only from --entry 0x08000002: two files for the same fault, one made without the entry, are merged and Stage 1 is rerun with the entry, so the add is a candidate; the checker starts at both entry points
@ stage1: --fault 0x08000002
@ stage1: --fault 0x08000002 --entry 0x08000002
@ decision: 0x08000004 CONVERT
@ expect: lists 0 candidate(s), the rerun with the merged entry points {0x8000002} finds 1 (the file was made with no --entry)
@ json: len(d['faults']) == 1 and len(d['faults'][0]['sources']) == 2 and d['faults'][0]['original']['S1_candidates'] == [0x08000004]
@ json: d['entry_points'] == [0x08000000, 0x08000002]
@ verdict: entry points: 0x8000000 (20), 0x8000002 (20)
@ verdict: 1 of 1 patched instructions

b.n    done
fault_site:
ldr    r0, [r4]
add.w  r1, r0, #1
done:
bx     lr
