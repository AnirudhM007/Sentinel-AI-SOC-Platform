import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# Configure the suite before app.database creates its engine. Never load
# sample cases into a developer's workspace or use their provider keys.
_test_dir = tempfile.TemporaryDirectory(prefix="sentinel-tests-")
os.environ.update(
    DATABASE_URL=f"sqlite:///{Path(_test_dir.name).as_posix()}/tests.db",
    VERCEL="0", VERCEL_ENV="development",
    LLM_PROVIDER="mock", MOCK_MODE="true",
    OPENAI_API_KEY="", VIRUSTOTAL_API_KEY="", ABUSEIPDB_API_KEY="",
    BRUTE_FORCE_THRESHOLD="5", TIME_WINDOW_MINUTES="15",
)

from app.database import engine, Base
import app.models  # Register all models with Base.metadata
from app.ml.train import train_and_initialize_baseline

Base.metadata.create_all(bind=engine)
train_and_initialize_baseline()


def pytest_sessionfinish(session, exitstatus):
    engine.dispose()
    _test_dir.cleanup()
