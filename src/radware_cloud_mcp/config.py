"""Configuration read from the ``.env`` file in the project folder."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from zoneinfo import ZoneInfo

from dotenv import dotenv_values

from radware_cloud_mcp.errors import ConfigurationError

PROJECT_ROOT = Path(__file__).resolve().parents[2]
"""Project folder, derived from the location of this file."""

ENV_FILE = PROJECT_ROOT / ".env"
DEFAULT_TIMEZONE = "UTC"
PLACEHOLDER_PREFIX = "REPLACE-WITH-"


@dataclass(frozen=True)
class Settings:
    """Server settings. Credentials are excluded from ``repr``."""

    api_key: str = field(repr=False)
    context: str = field(repr=False)
    timezone: ZoneInfo = field(default_factory=lambda: ZoneInfo(DEFAULT_TIMEZONE))
    max_events: int = 5000
    max_days: int = 90
    timeout: float = 30.0


def _credential(values: Mapping[str, str | None], name: str) -> str:
    """Read a credential without ever reporting its value in errors.

    The character check is also a security measure: the HTTP library would include
    the value of an invalid header in its own error message.
    """
    value = (values.get(name) or "").strip()
    if not value or value.startswith(PLACEHOLDER_PREFIX):
        raise ConfigurationError(f"{name} is missing from .env. Use .env.example as a template.")
    if not all("!" <= character <= "~" for character in value):
        raise ConfigurationError(f"{name} contains spaces or invalid characters: check .env.")
    return value


def _integer(
    values: Mapping[str, str | None], name: str, default: int, minimum: int, maximum: int
) -> int:
    """Read an optional integer and check its limits."""
    text = (values.get(name) or "").strip()
    if not text:
        return default
    try:
        number = int(text)
    except ValueError:
        number = minimum - 1
    if not minimum <= number <= maximum:
        raise ConfigurationError(f"{name} must be an integer between {minimum} and {maximum}.")
    return number


def load_settings(path: Path = ENV_FILE) -> Settings:
    """Read and validate the configuration.

    Values are not copied into the environment variables of the process.

    Args:
        path: File to read; the default one is in the project root.

    Raises:
        ConfigurationError: If the file is missing or a value is not valid.
    """
    if not path.is_file():
        raise ConfigurationError(
            f"Configuration file not found: {path}. Copy .env.example to .env and fill it in. "
            "If this is not the project folder, reinstall with 'pip install -e .'."
        )
    try:
        values = dotenv_values(path, interpolate=False, encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        raise ConfigurationError(
            "The .env file cannot be read: check its permissions and save it as UTF-8."
        ) from None

    try:
        timezone = ZoneInfo((values.get("RADWARE_TIMEZONE") or "").strip() or DEFAULT_TIMEZONE)
    except (KeyError, ValueError, OSError):
        raise ConfigurationError(
            "RADWARE_TIMEZONE is not a valid time zone (example: Europe/Rome)."
        ) from None

    return Settings(
        api_key=_credential(values, "RADWARE_API_KEY"),
        context=_credential(values, "RADWARE_CONTEXT"),
        timezone=timezone,
        max_events=_integer(values, "RADWARE_MAX_EVENTS", 5000, 1, 10_000),
        max_days=_integer(values, "RADWARE_MAX_DAYS", 90, 1, 366),
        timeout=float(_integer(values, "RADWARE_TIMEOUT", 30, 1, 120)),
    )
