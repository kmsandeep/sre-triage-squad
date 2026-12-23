"""Environment-driven configuration. No credentials are ever hardcoded.

``.env`` (see ``.env.example``) is loaded with ``python-dotenv`` when that
package is importable; a plain ``os.environ`` fallback keeps the project
usable in minimal images.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

_PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent

_TRUE_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})
_VALID_LEVELS: frozenset[str] = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})


def _load_dotenv() -> None:
    """Populate ``os.environ`` from ``<project root>/.env`` if possible."""
    try:
        from dotenv import load_dotenv  # type: ignore[import-untyped]
    except ModuleNotFoundError:  # pragma: no cover - optional dependency
        return
    env_file = _PROJECT_ROOT / ".env"
    if env_file.is_file():
        # Never overwrite a value the operator exported explicitly.
        load_dotenv(env_file, override=False)


def env_str(name: str, default: str) -> str:
    """Read a string setting, treating empty values as unset."""
    value = os.environ.get(name)
    return value.strip() if value is not None and value.strip() else default


def env_bool(name: str, default: bool) -> bool:
    """Read a boolean setting (``true``/``1``/``yes``/``on``, case-insensitive)."""
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    return value.strip().lower() in _TRUE_VALUES


def env_level(name: str, default: str) -> str:
    """Read a logging level, falling back to ``default`` when invalid."""
    value = env_str(name, default).upper()
    return value if value in _VALID_LEVELS else default


@dataclass(frozen=True, slots=True)
class Settings:
    """Immutable runtime configuration for the squad."""

    model_name: str = field(default_factory=lambda: env_str("MODEL_NAME", "gemini-2.5-flash"))
    app_name: str = field(default_factory=lambda: env_str("APP_NAME", "sre_squad"))
    log_level: str = field(default_factory=lambda: env_level("LOG_LEVEL", "INFO"))
    guardrails_enabled: bool = field(
        default_factory=lambda: env_bool("GUARDRAILS_ENABLED", True)
    )
    google_api_key: str = field(
        default_factory=lambda: env_str("GOOGLE_API_KEY", "")
        or env_str("GEMINI_API_KEY", "")
    )

    @property
    def has_llm_credential(self) -> bool:
        """True when a Gemini/Vertex credential is available in the env.

        Vertex AI applications authenticate with ADC instead of an API key, so
        an empty key here is a *hint*, never a hard failure.
        """
        if self.google_api_key:
            return True
        if env_str("GOOGLE_GENAI_USE_VERTEXAI", "").lower() in _TRUE_VALUES:
            return True
        return Path.home().joinpath(".config/gcloud/application_default_credentials.json").is_file()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return process-wide settings (loaded once, cached)."""
    _load_dotenv()
    settings = Settings()
    if not settings.google_api_key:
        # Not fatal: ADC-based Vertex AI auth is equally valid.
        from sre_squad._logging import get_logger

        get_logger("config").warning(
            "GOOGLE_API_KEY is unset; relying on Vertex AI ADC. "
            "Copy .env.example to .env for AI Studio keys."
        )
    return settings
