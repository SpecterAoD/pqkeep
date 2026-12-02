"""DE: Macht `scripts/` importierbar; wird von den Python-Tests zuerst importiert.
EN: Makes `scripts/` importable; the Python tests import it first."""
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
