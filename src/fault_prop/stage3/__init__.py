"""Stage 3: benign flag sets of every monitor point of the converted program, and the
detection matrix of a fault campaign.

A monitor point detects a run when the NZCV value it shows is outside its benign set,
the set of values it shows in fault-free runs with valid inputs. The sets come from
symbolic execution and an SMT solver and are complete (every other value is
unsatisfiable); a set is also exact when every value has an input that shows it
whatever the unknown values (an external call's results) are. Confirmed values are
replayed concretely.

Pipeline (one module per step):
    step1_load      Stage-2 JSON (converted program, monitor points, faults) and the
                    domain (objects, element ranges, registers, memory regions,
                    outputs, preserved state), every field checked
    step2_symexec   symbolic execution of the P-code over the domain (Z3); records the
                    NZCV term of every monitor execution
    step3_benign    benign set per monitor point: solver enumeration until unsat;
                    confirmed and unconfirmed values
    step4_concrete  Unicorn runs, fault injection (also inside IT blocks); checks:
                    witness replay, benign sweep
    step5_campaign  fault campaign per named fault model: reached / injected /
                    activated, effect class, faulty (wrong output) or not,
                    detecting monitors, TPR and FPR
    step6_report    report, JSON for Stage 4

Entry point:
    cli             python -m fault_prop.stage3 S2.json --domain DOMAIN.json --json S3.json
"""
