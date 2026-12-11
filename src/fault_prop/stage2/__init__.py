"""Stage 2: convert every data-processing instruction whose flag-setting form (s-form)
does not change the fault-free program, verify the converted program, analyse the
faults on it, and list its monitor points.

Pipeline (one module per step):
    step1_load     - read one or more Stage-1 JSON files (one per fault) of the same
                     listing, rebuild the program, merge entry points and faults, run
                     Stage 1 again for every fault with the merged entry points
    step2_golden   - fault-free analysis of the program (CFG without fault-induced
                     edges) and the flag-liveness check of every instruction to decide
    step3_encode   - assemble every s-form with GNU as, lift it, check it against the
                     original: size, flag writes, flag reads, register results (P-code)
    step4_select   - decide per instruction (CONVERT / REASSEMBLE / UNSAFE / ...) and
                     check the whole selection together (flag reaching definitions)
    step5_patch    - build the patched program (same addresses), lift it again and
                     verify it statically against the original
    step6_monitor  - monitor points for Stage 3: flags each one shows per fault (Stage 1
                     rerun on the patched program), registers and flags free right after
                     it, IT-block position
    step7_report   - text report, JSON, patched objdump listing, patch list, .bin patch

Entry points:
    cli            python -m fault_prop.stage2 S1.json [S1b.json ...] ...
    validate       python -m fault_prop.stage2.validate S2.json ...
                   (concrete differential check with Unicorn; needs the 'validate' extra)
"""
