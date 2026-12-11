"""Stage 2: which Stage-1 candidates can be converted to their flag-setting form
(s-form) without changing the program's behaviour, and the converted program.

Pipeline (one module per step):
    step1_load     - read one or more Stage-1 JSON files (one per fault) of the same
                     listing, rebuild the program, merge the candidate sets
    step2_golden   - fault-free analysis of the program (CFG without fault-induced
                     edges) and the flag-liveness check of every candidate
    step3_encode   - assemble every s-form with GNU as, lift it, check it against the
                     original: size, flag writes, flag reads, register results (P-code)
    step4_select   - decide per candidate (CONVERT / REASSEMBLE / UNSAFE / ...) and
                     check the whole selection together (flag reaching definitions)
    step5_patch    - build the patched program (same addresses), lift it again and
                     verify it statically against the original
    step6_monitor  - monitor points for Stage 3: flags each one shows per fault (Stage 1
                     rerun on the patched program), registers free right after it
    step7_report   - text report, JSON, patched objdump listing, patch list, .bin patch

Entry points:
    cli            python -m fault_prop.stage2 S1.json [S1b.json ...] ...
    validate       python -m fault_prop.stage2.validate S2.json ...
                   (concrete differential check with Unicorn; needs the 'validate' extra)
"""
