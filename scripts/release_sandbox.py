#!/usr/bin/env python3
"""DE: Sandbox-Modus der Rauchtests (#411, Entscheidung Thomas 11.12.2026: streng). PQKeep verlangt
volles Landlock (ABI 6, Kernel ab 6.12) und volles seccomp; sonst bricht es vor jeder privaten
Verarbeitung ab. Auf älteren Kerneln (z. B. GitHub-Runner 6.8) muss diese Ablehnung kommen – dann
laufen die übrigen Schritte mit `--no-sandbox`. Auf Kerneln ab 6.12 muss alles mit Sandbox laufen.
EN: Sandbox mode of the smoke tests (#411, decision 2026-12-11: strict). PQKeep needs full Landlock
(ABI 6, kernel 6.12+) and full seccomp, otherwise it stops before any private processing. On older
kernels (e.g. GitHub runners on 6.8) that refusal must happen – the remaining steps then use
`--no-sandbox`. On kernels 6.12+ everything must run with the sandbox."""

import platform
import re
import sys
from typing import Callable

# DE/EN: Landlock ABI 6 (Signal-/Socket-Abschottung) ab Kernel 6.12 / from kernel 6.12.
FULL_LANDLOCK = (6, 12)
SANDBOX_ERROR = "sandbox could not be enabled"


def full_landlock(release: str | None = None) -> bool:
    """DE: Bietet der Kernel volles Landlock? EN: Does the kernel offer full Landlock?"""
    if not sys.platform.startswith("linux"):
        return False
    match = re.match(r"(\d+)\.(\d+)", release or platform.release())
    return bool(match) and (int(match.group(1)), int(match.group(2))) >= FULL_LANDLOCK


def extra_args(probe: Callable[[list[str]], tuple[int, str]], release: str | None = None) -> list[str]:
    """DE: `probe(args)` startet `pqkeep --lang en <args> passphrase` und liefert (Exit, stderr).
    Ergebnis: zusätzliche Argumente für alle weiteren Aufrufe. EN: `probe(args)` runs
    `pqkeep --lang en <args> passphrase` and returns (exit, stderr); returns the extra arguments for
    all further calls."""
    if not sys.platform.startswith("linux"):
        return []
    code, err = probe([])
    full = full_landlock(release)
    if code == 0:
        if not full:
            # DE: Auf altem Kernel muss abgelehnt werden (fail-closed, Codex #450).
            # EN: On an old kernel the refusal is required (fail closed, Codex #450).
            raise RuntimeError("passphrase lief ohne volles Landlock / ran without full Landlock")
        return []
    if SANDBOX_ERROR in err and not full:
        # DE: Ablehnung geprüft; mit --no-sandbox muss es dann laufen. EN: refusal checked.
        code, err = probe(["--no-sandbox"])
        if code != 0:
            raise RuntimeError(f"--no-sandbox -> {code}: {err.strip()[:300]}")
        print("Hinweis / note: Kernel ohne volles Landlock – Ablehnung geprüft, weiter mit --no-sandbox")
        return ["--no-sandbox"]
    raise RuntimeError(f"passphrase -> {code}: {err.strip()[:300]}")
