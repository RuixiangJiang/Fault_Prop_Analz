@ skipped b.n: the two movs it jumped over now run
@ run: --fault 0x08000480 --model skip
@ affected: 0x08000482 0x08000484 0x08000486

0x08000480: B.N   0x08000486
0x08000482: MOVS  R1, #7
0x08000484: MOVS  R2, #8
0x08000486: ADD.W R3, R1, R2
