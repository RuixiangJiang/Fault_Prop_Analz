@ per-flag semantics: LSLS #6 cannot use the old C; ADC reads C
@ run: --fault 0x08000000
@ affected: 0x08000002 0x08000006 0x08000008 0x0800000c
@ json: d["instructions"][2]["flags_effective_read"] == []
@ json: d["instructions"][2]["flags_must_write"] == ["NG", "ZR", "CY"]
@ json: d["instructions"][2]["flags_preserved"] == ["OV"]
@ json: d["instructions"][4]["flags_effective_read"] == ["CY"]

adds   r0, r1, #1
add.w  r2, r0, #1
lsls   r3, r2, #6
ands.w r4, r3, #1
adc.w  r5, r4, r6
