"""Stage 3: complete benign flag sets of every monitor point of the converted program,
and the detection matrix of a fault campaign.

A monitor point detects a run when the NZCV value it shows is outside its benign set,
the set of values it shows in fault-free runs with valid inputs. The sets come from
symbolic execution and an SMT solver (complete: every other value is unsatisfiable),
and every value is replayed concretely (exact: none is in a set without a run).

Pipeline (one module per step):
    step1_load      Stage-2 JSON (converted program, monitor points, faults) and the
                    input domain (objects, element ranges, registers, memory regions)
    step2_symexec   symbolic execution of the P-code over the domain (Z3); records the
                    NZCV term of every monitor execution
    step3_benign    benign set per monitor point: solver enumeration until unsat
    step4_concrete  Unicorn runs; checks: witness replay, benign sweep (every element
                    value at every position, plus random inputs)
    step5_campaign  fault campaign: faulty runs, effective runs, detecting monitors, TPR
    step6_report    report, JSON for Stage 4

Entry point:
    cli             python -m fault_prop.stage3 S2.json --domain DOMAIN.json --json S3.json
"""
