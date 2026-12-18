"""Stage 3: invariant probes, and the detection matrix of a fault campaign.

A fault can only be seen where its effect is: at the fault site and in its forward
slice (per fault model). At each candidate point there, the solver proves invariants
of the registers the instruction writes, over every valid input (ranges, known
bits, bit relations, relations to other registers); each invariant gives active
probes from a template library (cmp, tst, eor, sub: flag-setting checks), and where
the instruction writes flags, the program's own N:Z:C:V is a passive probe. Each
probe's benign flag set is enumerated by the solver. A probe detects a run when it
shows flags outside its set.
Every probe is scored in a fault campaign; Stage 3's detection is all of them
together (no cost considered); Stage 4 chooses the probes and the rule over them.

Pipeline (one module per step):
    step1_load        Stage-2 JSON (program, faults) and the domain (objects,
                      element ranges, registers, memory regions, outputs, preserved
                      state), every field checked
    step2_symexec     symbolic execution of the P-code over the domain (Z3); records
                      the register terms at every pass through a probe point
    step3_invariants  candidate points (fault site and slice), invariants per
                      register: interval arithmetic, solver bounds, known bits,
                      relations proposed by samples and proved by the solver
    step4_probes      template library -> active probes (assembled, lifted), passive
                      probes (the program's flags), benign flag set of each by
                      solver enumeration, run-time check, cost data
    step5_concrete    Unicorn runs, fault injection (also inside IT blocks),
                      registers and flags recorded at the probe points
    step6_campaign    fault campaign per named fault model: reached / injected /
                      activated, effect class, faulty (wrong output) or not,
                      detecting probes, TPR and FPR
    step7_report      report, JSON for Stage 4

Entry point:
    cli               python -m fault_prop.stage3 S2.json --domain DOMAIN.json --json S3.json
"""
