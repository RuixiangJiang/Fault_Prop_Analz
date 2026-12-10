"""Stage 1: static forward slice of a faulted Thumb-2 instruction.

Pipeline (one module per step):
    step1_listing  - read objdump output or plain assembly -> list[Insn]
    step2_lift     - lift each instruction to raw P-code with pypcode -> list[Lifted]
    step3_cfg      - basic blocks, successors, loops, post-dominators -> CFG
    step4_domain   - abstract state (taint + golden address values) and the
                     per-instruction transfer function
    step5_slice    - seed the fault, run the fixpoint, add control regions
    step6_report   - S1 (affected arithmetic instructions), per-flag semantics,
                     flag-liveness check of the s-form conversion, table and JSON

Entry points:
    cli            python -m fault_prop.stage1 LISTING --fault ADDR ...
    validate       python -m fault_prop.stage1.validate LISTING --fault ADDR ...
                   (concrete soundness check with Unicorn; needs the 'validate' extra)
"""
