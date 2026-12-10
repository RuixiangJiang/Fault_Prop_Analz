"""Run the test_* functions of a test module without pytest (python tests/stageN/test_x.py)."""
from __future__ import annotations

import unittest


def run_all(namespace: dict) -> int:
    tests = [(n, f) for n, f in namespace.items() if n.startswith("test_") and callable(f)]
    fails = skips = 0
    for n, fn in tests:
        try:
            fn()
            print(f"PASS  {n}")
        except unittest.SkipTest as e:
            skips += 1
            print(f"SKIP  {n}: {e}")
        except AssertionError as e:
            fails += 1
            print(f"FAIL  {n}: {e}")
    ran = len(tests) - skips
    print(f"\n{ran - fails}/{ran} passed" + (f", {skips} skipped" if skips else ""))
    return 1 if fails else 0
