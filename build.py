#!/usr/bin/env python3
"""Put src/poisoned_pawn.py into .chainguard/ci/poisoned-pawn.yaml. Use --check to only compare."""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
OUT = ROOT / ".chainguard/ci/poisoned-pawn.yaml"
HEADER = """\
# Poisoned Pawn: catches repositories that attack you when you open them.
#
# Some settings files start a command as soon as you open a project in an editor or coding
# agent. This check runs those commands here first, with fake credentials and no network, and
# fails if one reads a credential, contacts a server or changes your shell settings.
#
# It works in any repository. To install it, copy this file to one of these places:
#   .chainguard/ci/poisoned-pawn.yaml   if you have no Checks yet, or use the .chainguard/ci/ folder
#   .chainguard/poisoned-pawn.yaml      if you have a single .chainguard/ci.yaml file
#
# To report problems without blocking a merge, add "policy: advisory" next to "timeout".
# The script below is generated from src/poisoned_pawn.py, so edit that file instead.
version: 1
environment:
  # strace watches the commands. The rest are programs that hooks often use.
  packages: [bash, busybox, curl, git, jq, nodejs-22, npm, pnpm, python-3.13, strace, uv, yarn]
checks:
  run-on-open:
    description: >-
      Runs the commands that start when someone opens this repository in an editor or coding
      agent, and fails if one steals credentials, contacts a server or changes shell settings.
    shell: python-3.13
    timeout: 15m
    script: |
"""


def render():
    source = (ROOT / "src/poisoned_pawn.py").read_text()
    # The whole script becomes one argument, and Linux limits an argument to 128 KiB.
    assert "\t" not in source and len(source.encode()) < 100_000
    return HEADER + "".join(f"      {x}\n" if x else "\n" for x in source.splitlines())


if __name__ == "__main__":
    if "--check" in sys.argv:
        sys.exit(0 if OUT.exists() and OUT.read_text() == render() else "Run build.py: the YAML is out of date.")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(render())
    print(f"Wrote {OUT.relative_to(ROOT)}")
