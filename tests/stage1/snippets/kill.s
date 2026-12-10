@ a constant overwrite kills the taint
@ run: --fault 0x08000480
@ affected: none

0x08000480: LDR   R0, [R4]
0x08000482: MOV.W R0, #0
0x08000486: ADD.W R7, R0, #1
