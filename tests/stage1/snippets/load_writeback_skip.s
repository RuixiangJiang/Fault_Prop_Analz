@ skipping a post-indexed load leaves both the loaded register and the base stale
@ run: --fault 0x08000480 --model skip
@ affected: 0x08000484 0x08000488

0x08000480: LDR.W R1, [R2], #4
0x08000484: ADD.W R3, R2, #0
0x08000488: ADD.W R5, R1, #0
