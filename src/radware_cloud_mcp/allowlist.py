"""Closed list of the allowed HTTP operations.

The method alone cannot tell reads from writes: reports are read with POST and, on
the same path ``/v1/gms/applications/``, GET reads while POST manages applications.
Each entry is therefore a method + path pair.
"""

from __future__ import annotations

import re
from enum import Enum

from radware_cloud_mcp.errors import NotAllowedError, ParameterError

_ID = r"[A-Za-z0-9][A-Za-z0-9-]{0,63}"
_REPORTS = "/mgmt/monitor/reporter/reports-ext"


class Operation(Enum):
    """Read operations the client can perform."""

    APPLICATIONS = ("GET", "/v1/gms/applications/")
    CERTIFICATES = ("GET", "/v1/configuration/sslcertificates/")
    BOT_STATUS = ("GET", "/v2/configuration/applications/{id}/antibot/summary")
    WAF_EVENTS = ("POST", f"{_REPORTS}/APPWALL_REPORTS")
    WAF_TRANSACTIONS = ("POST", f"{_REPORTS}/APPWALL_STATISTICS_REPORTS")
    WEB_DDOS_ATTACKS = ("POST", f"{_REPORTS}/L7_DDOS_ATTACK_REPORT")
    BOT_EVENTS = ("POST", "/antibot/reports/v2/fetch/bad-bot/iia-list")

    @property
    def method(self) -> str:
        """HTTP method of the operation."""
        return self.value[0]

    def path(self, identifier: str | None = None) -> str:
        """Build the path, inserting the identifier only where expected.

        Raises:
            ParameterError: If the identifier is missing, unexpected or not valid.
        """
        template = self.value[1]
        if "{id}" not in template:
            if identifier is not None:
                raise ParameterError("This operation does not accept an identifier.")
            return template
        if identifier is None or not re.fullmatch(_ID, identifier):
            raise ParameterError("Invalid application identifier.")
        return template.replace("{id}", identifier)


_ALLOWED = tuple(
    (op.method, re.compile(re.escape(op.value[1]).replace(re.escape("{id}"), _ID)))
    for op in Operation
)


def check_allowed(method: str, path: str) -> None:
    """Block every method + path pair that is not in the list.

    Raises:
        NotAllowedError: If the pair is not allowed.
    """
    if not any(method == m and pattern.fullmatch(path) for m, pattern in _ALLOWED):
        raise NotAllowedError("Request blocked: it is not one of the allowed reads.")
