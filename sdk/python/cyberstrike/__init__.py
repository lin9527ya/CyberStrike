"""CyberStrike Python SDK (stdlib only).

Talks to the Teamserver Web/Connect-JSON endpoint (for example
``http://127.0.0.1:7446``) using ``POST /cyberstrike.v1.ControlService/<Method>``
and the SSE stream ``/api/web/events/stream``. No third-party packages are
required; the same manual Teamserver works with or without AI components.
"""

from .client import (
    CyberStrikeError,
    Client,
    Credentials,
    TERMINAL_STATES,
    TaskError,
    TaskRequest,
    default_credentials_path,
    decode_base64,
)

__version__ = "0.1.0"
__all__ = [
    "Client",
    "Credentials",
    "CyberStrikeError",
    "TaskError",
    "TaskRequest",
    "TERMINAL_STATES",
    "default_credentials_path",
    "decode_base64",
]
