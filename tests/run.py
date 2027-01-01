#!/usr/bin/env python3
"""Run every case in its own offline container: python3 tests/run.py [case ...]"""
import concurrent.futures
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
IMAGE = "poisoned-pawn-test"
sys.path.insert(0, str(ROOT / "tests"))
from cases import CASES  # noqa: E402


def run(name):
    # Docker takes the ptrace permission away from root and blocks some system calls. A virtual
    # machine does neither, so turn both off. The container still has no network.
    p = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--cap-add", "SYS_PTRACE",
         "--security-opt", "seccomp=unconfined", "-v", f"{ROOT}:/src:ro", IMAGE,
         "python3", "/src/tests/cases.py", name],
        capture_output=True, text=True, timeout=120)
    return name, p.returncode, p.stdout + p.stderr


if __name__ == "__main__":
    subprocess.run([sys.executable, str(ROOT / "build.py"), "--check"], check=True)
    yaml = (ROOT / ".chainguard/ci/poisoned-pawn.yaml").read_text()
    # Install exactly the packages the check asks for, so a missing one fails here too.
    packages = re.search(r"packages: \[(.*)\]", yaml).group(1).replace(",", "")
    subprocess.run(["docker", "build", "-q", "-t", IMAGE, "-"], check=True, text=True,
                   stdout=subprocess.DEVNULL,
                   input=f"FROM cgr.dev/chainguard/wolfi-base\nUSER root\nRUN apk add --no-cache {packages}\n")
    names = sys.argv[1:] or list(CASES)
    failed = 0
    with concurrent.futures.ThreadPoolExecutor(min(8, os.cpu_count() or 2)) as pool:
        for name, code, output in pool.map(run, names):
            print(("ok    " if code == 0 else "FAIL  ") + name)
            if code or len(names) == 1:
                print("      " + output.strip().replace("\n", "\n      "))
            failed += code != 0
    print(f"\n{len(names) - failed} of {len(names)} passed")
    sys.exit(bool(failed))
