"""Reading of the .env file and protection of credentials."""

from pathlib import Path

import pytest

from radware_cloud_mcp.config import PROJECT_ROOT, load_settings
from radware_cloud_mcp.errors import ConfigurationError

SECRET = "very-secret-value"


def write(folder: Path, text: str) -> Path:
    path = folder / "test.env"
    path.write_text(text, encoding="utf-8")
    return path


def test_root_is_the_project_folder() -> None:
    assert (PROJECT_ROOT / "pyproject.toml").is_file()


def test_loads_values_without_interpolation(tmp_path: Path) -> None:
    settings = load_settings(
        write(tmp_path, "RADWARE_API_KEY=ab${HOME}cd\nRADWARE_CONTEXT=ctx\nRADWARE_MAX_EVENTS=10\n")
    )
    assert settings.api_key == "ab${HOME}cd"
    assert (settings.max_events, settings.max_days, settings.timezone.key) == (10, 90, "UTC")


def test_repr_hides_credentials(tmp_path: Path) -> None:
    settings = load_settings(
        write(tmp_path, f"RADWARE_API_KEY={SECRET}\nRADWARE_CONTEXT={SECRET}\n")
    )
    assert SECRET not in repr(settings)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("RADWARE_CONTEXT=ctx\n", "RADWARE_API_KEY"),
        ("RADWARE_API_KEY=REPLACE-WITH-YOUR-API-KEY\nRADWARE_CONTEXT=c\n", "RADWARE_API_KEY"),
        (f'RADWARE_API_KEY="{SECRET} x"\nRADWARE_CONTEXT=c\n', "invalid characters"),
        (f"RADWARE_API_KEY={SECRET}\nRADWARE_CONTEXT=c\nRADWARE_MAX_DAYS=many\n", "MAX_DAYS"),
        (f"RADWARE_API_KEY={SECRET}\nRADWARE_CONTEXT=c\nRADWARE_TIMEZONE=../x\n", "TIMEZONE"),
    ],
)
def test_clear_errors_without_secrets(tmp_path: Path, text: str, expected: str) -> None:
    with pytest.raises(ConfigurationError, match=expected) as error:
        load_settings(write(tmp_path, text))
    assert SECRET not in str(error.value)


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="not found"):
        load_settings(tmp_path / "missing")


def test_env_template_has_only_placeholders() -> None:
    with pytest.raises(ConfigurationError, match="RADWARE_API_KEY"):
        load_settings(PROJECT_ROOT / ".env.example")
