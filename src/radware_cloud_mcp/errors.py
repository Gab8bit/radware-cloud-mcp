"""Expected errors, with messages meant to be shown to the user."""


class RadwareError(Exception):
    """Expected error whose message never contains credentials."""


class ConfigurationError(RadwareError):
    """The ``.env`` file is missing or contains invalid values."""


class ParameterError(RadwareError):
    """A parameter received by a tool is not valid."""


class NotAllowedError(RadwareError):
    """The HTTP request is not in the list of allowed operations."""


class ApiError(RadwareError):
    """The API returned an error or cannot be reached."""


class AccessError(ApiError):
    """The API rejected the credentials (HTTP 401)."""


class FormatError(RadwareError):
    """The API response does not have the expected structure."""
