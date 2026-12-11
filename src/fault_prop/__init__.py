"""Fault propagation analysis for Thumb-2 (Cortex-M) code.

Stages of the detection pipeline, one subpackage each:
    fault_prop.stage1   which instructions a faulted instruction may affect
                        (S1 by propagation and by observation)
    fault_prop.stage2   which of them can be converted to their flag-setting form
                        without changing the fault-free program; the converted program
"""
__version__ = "0.2.0"
