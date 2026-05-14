import os
from pathlib import Path


EMA_ALPHA = 0.05
CHAIN_WINDOW_SECONDS = 10 * 60
SCORE_WEIGHTS = {"hour": 0.4, "ip": 0.3, "rarity": 0.3}
RISK_THRESHOLDS = {"HIGH": 0.8, "MEDIUM": 0.5}
PRIVILEGED_EVENTS = {"CreateUser", "AttachUserPolicy", "CreateAccessKey"}


def _load_repo_env_file() -> None:
    env_path = Path(__file__).resolve().parents[2] / ".env"
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip("\"' ")
        if key and key not in os.environ:
            os.environ[key] = value


def get_gemini_api_key() -> str:
    return os.getenv("GEMINI_API_KEY", "").strip()


def get_gemini_model() -> str:
    return os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()


def get_investigator_backend() -> str:
    return os.getenv("INVESTIGATOR_BACKEND", "gemini_direct").strip().lower()


def demo_skip_llm() -> bool:
    """When true, never call Gemini/LangChain (use offline demo verdict)."""
    return os.getenv("DEMO_SKIP_LLM", "").strip().lower() in ("1", "true", "yes")


_load_repo_env_file()
