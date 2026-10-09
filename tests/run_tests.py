"""Run every test module and report one summary.

Each suite is a standalone script that exits non-zero on failure, so this simply
runs them in order and aggregates. Suites are independent by design: each one
proves one module, and the end-to-end suite proves they still fit together.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

# Fixtures and samples are generated, not committed as opaque blobs, so the
# suites build them first. This keeps a fresh checkout runnable.
PREPARE = ("make_fixtures.py", "make_samples.py")
SUITES = (
    "test_net_util.py",
    "test_urls.py",
    "test_attachments.py",
    "test_html_analysis.py",
    "test_guidance.py",
    "test_html_report.py",
    "test_end_to_end.py",
)


def run(script: str) -> tuple[bool, str]:
    result = subprocess.run(
        [sys.executable, str(HERE / script)],
        cwd=ROOT, capture_output=True, text=True,
        encoding="utf-8", errors="replace",
        env={**_env(), "PYTHONIOENCODING": "utf-8"},
    )
    return result.returncode == 0, (result.stdout or "") + (result.stderr or "")


def _env() -> dict:
    import os

    env = dict(os.environ)
    # Let the child import the package from the repo root regardless of cwd.
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(ROOT) + (os.pathsep + existing if existing else "")
    return env


def main() -> int:
    print("=" * 72)
    print("Preparing fixtures and samples")
    print("=" * 72)
    for script in PREPARE:
        ok, output = run(script)
        if not ok:
            print(output)
            print(f"FAILED while running {script}")
            return 1

    print()
    print("=" * 72)
    print("Running test suites")
    print("=" * 72)
    failures: list[str] = []
    total_pass = 0
    for suite in SUITES:
        ok, output = run(suite)
        passed = sum(1 for line in output.splitlines() if line.startswith("PASS"))
        total_pass += passed
        status = "PASS" if ok else "FAIL"
        print(f"{status}  {suite:<28} {passed:>4} checks")
        if not ok:
            failures.append(suite)
            for line in output.splitlines():
                if line.startswith("FAIL") or "FAILURE" in line or "Traceback" in line:
                    print("      " + line.strip())

    print()
    print("=" * 72)
    if failures:
        print(f"FAILED: {', '.join(failures)}")
        return 1
    print(f"All {len(SUITES)} suites passed ({total_pass} checks).")
    return 0


if __name__ == "__main__":
    sys.exit(main())