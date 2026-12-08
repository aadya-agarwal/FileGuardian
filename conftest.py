"""
pytest bootstrap: point FileGuardian at a throwaway data/log/watch directory
BEFORE any project module (and therefore config.py) is imported, so the test
suite can never read or overwrite the real database in ./data.
"""
import os
import sys
import tempfile

_ROOT = os.path.dirname(os.path.abspath(__file__))
_TMP = tempfile.mkdtemp(prefix="fileguardian_test_")

os.environ.setdefault("FILEGUARDIAN_DATA_DIR", os.path.join(_TMP, "data"))
os.environ.setdefault("FILEGUARDIAN_LOG_DIR", os.path.join(_TMP, "logs"))
os.environ.setdefault("FILEGUARDIAN_WATCH_DIR", os.path.join(_TMP, "watch"))
# Feature tests exercise the app without signing in; tests/test_auth.py enables auth itself.
os.environ.setdefault("FILEGUARDIAN_AUTH", "off")

if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
