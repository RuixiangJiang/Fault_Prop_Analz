@ --region in JSON: candidates inside the region
@ run: --fault-index 0 --region 08000000:08000006
@ affected: 0x08000002 0x08000006 0x0800000a
@ json: d["S1_region_candidates"] == [1, 2]
@ json: d["S1_observation"] == [1, 2, 3]

ldr    r0, [r4]
add.w  r1, r0, #1
add.w  r2, r1, #1
add.w  r3, r2, #1
