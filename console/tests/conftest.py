import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))         # console/ -> package `app`
sys.path.insert(0, str(HERE.parent.parent))  # racine  -> package `agent`
