"""Zero-dependency CyberStrike Python SDK client."""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Union

TERMINAL_STATES = frozenset(
    {
        "TASK_STATE_COMMITTED",
        "TASK_STATE_REJECTED_POLICY",
        "TASK_STATE_REJECTED_HUMAN",
        "TASK_STATE_INVALIDATED_STALE",
        "TASK_STATE_CANCELLED_LOCAL",
        "TASK_STATE_EXPIRED_TTL",
        "TASK_STATE_UNCERTAIN_MANUAL_CHECK",
        "TASK_STATE_CANCELLED_ON_TARGET",
        "TASK_STATE_COMPLETED_AFTER_CANCEL",
        "TASK_STATE_FAILED",
        "TASK_STATE_CANCELLED_PREEMPTED",
        "TASK_STATE_UNCERTAIN_SESSION_LOST",
    }
)

_CAMEL_RE = re.compile(r"(?<!^)(?=[A-Z])")


class CyberStrikeError(RuntimeError):
    """An RPC or transport failure mapped from Connect-JSON / HTTP."""

    def __init__(self, message: str, code: str = "", http_status: int = 0):
        super().__init__(message)
        self.message = message
        self.code = code
        self.http_status = http_status

    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return f"CyberStrikeError(code={self.code!r}, http_status={self.http_status}, message={self.message!r})"


class TaskError(CyberStrikeError):
    """A terminal task that did not finish in TASK_STATE_COMMITTED."""

    def __init__(self, task: Dict[str, Any]):
        self.task = task
        state = task.get("state", "")
        detail = task.get("error_detail") or task.get("errorDetail") or task.get("error_code") or ""
        message = f"task {task.get('task_id') or task.get('taskId', '?')} ended in {state}"
        if detail:
            message += f": {detail}"
        super().__init__(message, code="task_failed", http_status=0)


def _snake(name: str) -> str:
    if "_" in name and name.lower() == name:
        return name
    return _CAMEL_RE.sub("_", name).lower()


def _normalize(value: Any) -> Any:
    """Recursively convert protojson camelCase keys to snake_case."""
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            key = _snake(k)
            if key in out and key != k:
                out[k] = _normalize(v)
            out[key] = _normalize(v)
        return out
    if isinstance(value, list):
        return [_normalize(v) for v in value]
    return value


def decode_base64(value: str) -> bytes:
    """Decode a protojson bytes field (standard or URL-safe base64)."""
    if not value:
        return b""
    padded = value + "=" * (-len(value) % 4)
    try:
        return base64.b64decode(padded, validate=False)
    except Exception:
        return base64.urlsafe_b64decode(padded)


def _encode_params_json(params: Any) -> str:
    if params is None:
        raw = "{}"
    elif isinstance(params, bytes):
        raw = params.decode("utf-8")
    elif isinstance(params, str):
        raw = params
    else:
        raw = json.dumps(params, separators=(",", ":"), ensure_ascii=False)
    return base64.b64encode(raw.encode("utf-8")).decode("ascii")


def _parse_time(value: Any) -> Optional[datetime]:
    if not value:
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def default_credentials_path() -> Path:
    """Default path for the Python SDK's Web/Connect-JSON credentials.

    Kept separate from c2ctl's gRPC credentials because the Python SDK talks to
    the Web Connect-JSON endpoint. Override with CYBERSTRIKE_PYTHON_CREDENTIALS.
    """
    env = os.environ.get("CYBERSTRIKE_PYTHON_CREDENTIALS", "").strip()
    if env:
        return Path(env)
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "cyberstrike" / "python_credentials.json"


@dataclass
class Credentials:
    base_url: str
    access_token: str = ""
    operator: str = ""
    expires_at: str = ""
    cert_file: str = ""
    key_file: str = ""
    ca_file: str = ""

    def expired(self, now: Optional[datetime] = None) -> bool:
        exp = _parse_time(self.expires_at)
        if exp is None:
            return False
        return (now or datetime.now(timezone.utc)) >= exp

    def to_dict(self) -> Dict[str, str]:
        out = {"base_url": self.base_url.rstrip("/"), "access_token": self.access_token, "operator": self.operator}
        if self.expires_at:
            out["expires_at"] = self.expires_at
        if self.cert_file:
            out["cert_file"] = self.cert_file
        if self.key_file:
            out["key_file"] = self.key_file
        if self.ca_file:
            out["ca_file"] = self.ca_file
        return out

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Credentials":
        data = _normalize(data)
        return cls(
            base_url=str(data.get("base_url") or data.get("server") or "").rstrip("/"),
            access_token=str(data.get("access_token") or ""),
            operator=str(data.get("operator") or ""),
            expires_at=str(data.get("expires_at") or ""),
            cert_file=str(data.get("cert_file") or ""),
            key_file=str(data.get("key_file") or ""),
            ca_file=str(data.get("ca_file") or ""),
        )

    def save(self, path: Optional[Union[str, Path]] = None) -> Path:
        target = Path(path) if path else default_credentials_path()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        return target

    @classmethod
    def load(cls, path: Optional[Union[str, Path]] = None) -> "Credentials":
        target = Path(path) if path else default_credentials_path()
        try:
            raw = target.read_text(encoding="utf-8")
        except OSError as exc:
            raise CyberStrikeError(f"read credentials {target}: {exc}", code="credentials") from exc
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise CyberStrikeError(f"parse credentials {target}: {exc}", code="credentials") from exc
        creds = cls.from_dict(data)
        if not creds.base_url:
            raise CyberStrikeError("credentials incomplete: base_url required", code="credentials")
        if creds.expired():
            raise CyberStrikeError("access token expired; log in again", code="unauthenticated", http_status=401)
        if not creds.access_token and not (creds.cert_file and creds.key_file and creds.ca_file):
            raise CyberStrikeError("credentials incomplete: access_token or mTLS files required", code="credentials")
        return creds


@dataclass
class TaskRequest:
    """Typed CreateTask request (Params may be a dict/list/JSON string)."""

    session_id: str
    capability_id: str
    params: Any = field(default_factory=dict)
    idempotency_key: str = ""
    trace_id: str = ""
    force: bool = False
    envelope_id: str = ""
    fencing_token: int = 0

    def to_payload(self) -> Dict[str, Any]:
        if not self.session_id or not self.capability_id:
            raise ValueError("session_id and capability_id are required")
        payload: Dict[str, Any] = {
            "session_id": self.session_id,
            "capability_id": self.capability_id,
            "params_json": _encode_params_json(self.params),
            "idempotency_key": self.idempotency_key or uuid.uuid4().hex,
            "trace_id": self.trace_id or uuid.uuid4().hex,
            "force": bool(self.force),
            "envelope_id": self.envelope_id,
            "fencing_token": str(int(self.fencing_token)),
        }
        return payload


class Client:
    """Connect-JSON + SSE client for one CyberStrike Teamserver."""

    def __init__(
        self,
        base_url: str,
        access_token: Optional[str] = None,
        *,
        operator: str = "python-sdk",
        timeout: float = 15.0,
        cert_file: Optional[str] = None,
        key_file: Optional[str] = None,
        ca_file: Optional[str] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        base = (base_url or "").strip().rstrip("/")
        if not base.startswith(("http://", "https://")):
            raise ValueError("base_url must start with http:// or https:// (Teamserver Web/Connect address)")
        self.base_url = base
        self.access_token = access_token or ""
        self.operator = operator
        self.timeout = float(timeout)
        self.cert_file = cert_file or ""
        self.key_file = key_file or ""
        self.ca_file = ca_file or ""
        self._ssl = ssl_context
        if base.startswith("https://") and self._ssl is None:
            self._ssl = self._build_ssl_context()
        self._event_ssl = self._ssl

    def _build_ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context(cafile=self.ca_file or None)
        if self.cert_file or self.key_file:
            if not (self.cert_file and self.key_file):
                raise ValueError("cert_file and key_file must be provided together")
            ctx.load_cert_chain(certfile=self.cert_file, keyfile=self.key_file)
        return ctx

    def _headers(self, event_stream: bool = False) -> Dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if event_stream:
            headers["Accept"] = "text/event-stream"
        if self.access_token:
            headers["Authorization"] = f"Bearer {self.access_token}"
        return headers

    def _url(self, method: str) -> str:
        return f"{self.base_url}/cyberstrike.v1.ControlService/{method}"

    def _open(self, req: urllib.request.Request, *, stream: bool = False, timeout: Optional[float] = None):
        url = req.full_url
        ctx = (self._event_ssl if stream else self._ssl) if url.startswith("https://") else None
        return urllib.request.urlopen(req, timeout=self.timeout if timeout is None else timeout, context=ctx)

    def call(self, method: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Invoke one Connect-JSON unary RPC and return a snake_case dict."""
        if not method:
            raise ValueError("method is required")
        body = json.dumps(payload or {}, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(self._url(method), data=body, headers=self._headers(), method="POST")
        try:
            with self._open(req) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            self._raise_http_error(exc)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise CyberStrikeError(f"{method} request failed: {exc}", code="network") from exc
        if not raw.strip():
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CyberStrikeError(f"{method} returned invalid JSON: {exc}", code="decode") from exc
        return _normalize(data) if isinstance(data, dict) else {"value": _normalize(data)}

    @staticmethod
    def _raise_http_error(exc: urllib.error.HTTPError) -> None:
        body = b""
        try:
            body = exc.read()
        except Exception:
            pass
        code = ""
        message = f"HTTP {exc.code}"
        try:
            parsed = json.loads(body.decode("utf-8"))
            if isinstance(parsed, dict):
                code = str(parsed.get("code") or "")
                message = str(parsed.get("message") or parsed.get("error") or message)
        except Exception:
            text = body.decode("utf-8", errors="replace").strip()
            if text:
                message = text[:500]
        raise CyberStrikeError(message, code=code or str(exc.code), http_status=int(exc.code)) from exc

    # --- credentials / login -------------------------------------------------

    @classmethod
    def login(
        cls,
        base_url: str,
        operator_token: str,
        client_name: str = "python-sdk",
        *,
        save_path: Optional[Union[str, Path]] = None,
        timeout: float = 15.0,
        cert_file: Optional[str] = None,
        key_file: Optional[str] = None,
        ca_file: Optional[str] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> "Client":
        """Exchange an operator bootstrap/account token for a short-lived access token."""
        if not operator_token:
            raise ValueError("operator_token is required")
        client = cls(
            base_url,
            timeout=timeout,
            cert_file=cert_file,
            key_file=key_file,
            ca_file=ca_file,
            ssl_context=ssl_context,
        )
        resp = client.call("Login", {"token": operator_token, "client_name": client_name})
        token = str(resp.get("access_token") or "")
        if not token:
            raise CyberStrikeError("Login response missing access_token", code="decode")
        client.access_token = token
        client.operator = client_name
        if save_path is not None:
            Credentials(
                base_url=client.base_url,
                access_token=token,
                operator=client_name,
                expires_at=str(resp.get("expires_at") or ""),
                cert_file=cert_file or "",
                key_file=key_file or "",
                ca_file=ca_file or "",
            ).save(save_path)
        return client

    @classmethod
    def from_credentials(
        cls, path: Optional[Union[str, Path]] = None, *, timeout: float = 15.0
    ) -> "Client":
        creds = Credentials.load(path)
        return cls(
            creds.base_url,
            creds.access_token,
            operator=creds.operator or "python-sdk",
            timeout=timeout,
            cert_file=creds.cert_file or None,
            key_file=creds.key_file or None,
            ca_file=creds.ca_file or None,
        )

    def save_credentials(self, path: Optional[Union[str, Path]] = None) -> Path:
        return Credentials(
            base_url=self.base_url,
            access_token=self.access_token,
            operator=self.operator,
            cert_file=self.cert_file,
            key_file=self.key_file,
            ca_file=self.ca_file,
        ).save(path)

    # --- control-plane convenience methods ----------------------------------

    def server_info(self) -> Dict[str, Any]:
        return self.call("GetServerInfo")

    def list_listeners(self) -> List[Dict[str, Any]]:
        return list(self.call("ListListeners").get("listeners") or [])

    def list_sessions(self, include_closed: bool = False) -> List[Dict[str, Any]]:
        return list(self.call("ListSessions", {"include_closed": bool(include_closed)}).get("sessions") or [])

    def list_tasks(self, session_id: str = "", limit: int = 0) -> List[Dict[str, Any]]:
        payload: Dict[str, Any] = {"session_id": session_id}
        if limit > 0:
            payload["limit"] = int(limit)
        return list(self.call("ListTasks", payload).get("tasks") or [])

    def get_task(self, task_id: str) -> Dict[str, Any]:
        resp = self.call("GetTask", {"task_id": task_id})
        task = resp.get("task")
        if not isinstance(task, dict):
            raise CyberStrikeError(f"GetTask {task_id} returned no task", code="decode")
        return task

    def list_capabilities(self) -> List[Dict[str, Any]]:
        return list(self.call("ListCapabilities").get("capabilities") or [])

    def list_approvals(self, include_decided: bool = False) -> List[Dict[str, Any]]:
        return list(self.call("ListApprovals", {"include_decided": bool(include_decided)}).get("approvals") or [])

    def decide_approval(self, task_id: str, approve: bool, reason: str = "") -> Dict[str, Any]:
        resp = self.call("DecideApproval", {"task_id": task_id, "approve": bool(approve), "reason": reason})
        return resp.get("task") or {}

    def approve(self, task_id: str, reason: str = "approved by python-sdk") -> Dict[str, Any]:
        return self.decide_approval(task_id, True, reason)

    def reject(self, task_id: str, reason: str = "rejected by python-sdk") -> Dict[str, Any]:
        return self.decide_approval(task_id, False, reason)

    def create_task(
        self,
        request: Union[TaskRequest, str],
        capability_id: Optional[str] = None,
        params: Any = None,
        *,
        force: bool = False,
        envelope_id: str = "",
        idempotency_key: str = "",
        trace_id: str = "",
        fencing_token: int = 0,
    ) -> Dict[str, Any]:
        """Create a task. Either pass a TaskRequest or (session_id, capability_id, params)."""
        if isinstance(request, TaskRequest):
            if capability_id is not None or params is not None:
                raise ValueError("when passing TaskRequest, positional capability_id/params must be omitted")
            req = request
        else:
            if not capability_id:
                raise ValueError("capability_id is required")
            req = TaskRequest(
                session_id=request,
                capability_id=capability_id,
                params={} if params is None else params,
                idempotency_key=idempotency_key,
                trace_id=trace_id,
                force=force,
                envelope_id=envelope_id,
                fencing_token=fencing_token,
            )
        resp = self.call("CreateTask", req.to_payload())
        task = resp.get("task")
        if not isinstance(task, dict):
            raise CyberStrikeError("CreateTask returned no task", code="decode")
        return task

    def wait_task(
        self,
        task_id: str,
        *,
        interval: float = 0.25,
        timeout: float = 60.0,
        raise_on_error: bool = False,
    ) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout if timeout and timeout > 0 else None
        last: Optional[Dict[str, Any]] = None
        while True:
            task = self.get_task(task_id)
            last = task
            if task.get("state") in TERMINAL_STATES:
                if raise_on_error and task.get("state") != "TASK_STATE_COMMITTED":
                    raise TaskError(task)
                return task
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError(f"timed out waiting for task {task_id} (last state {task.get('state')})")
            time.sleep(max(0.01, interval))

    def run_task(
        self,
        session_id: str,
        capability_id: str,
        params: Any = None,
        *,
        force: bool = False,
        envelope_id: str = "",
        idempotency_key: str = "",
        trace_id: str = "",
        fencing_token: int = 0,
        interval: float = 0.25,
        timeout: float = 60.0,
        raise_on_error: bool = False,
    ) -> Dict[str, Any]:
        task = self.create_task(
            session_id,
            capability_id,
            params,
            force=force,
            envelope_id=envelope_id,
            idempotency_key=idempotency_key,
            trace_id=trace_id,
            fencing_token=fencing_token,
        )
        if task.get("state") in TERMINAL_STATES:
            if raise_on_error and task.get("state") != "TASK_STATE_COMMITTED":
                raise TaskError(task)
            return task
        return self.wait_task(task.get("task_id", ""), interval=interval, timeout=timeout, raise_on_error=raise_on_error)

    def cancel_task(self, task_id: str, reason: str = "") -> Dict[str, Any]:
        return self.call("CancelTask", {"task_id": task_id, "reason": reason}).get("task") or {}

    def cancel_session_tasks(self, session_id: str, *, cascade: bool = False, reason: str = "") -> Dict[str, Any]:
        return self.call(
            "CancelSessionTasks", {"session_id": session_id, "reason": reason, "cascade": bool(cascade)}
        )

    def list_events(self, since_seq: int = 0, limit: int = 100) -> List[Dict[str, Any]]:
        resp = self.call("ListEvents", {"since_seq": str(max(0, int(since_seq))), "limit": int(limit)})
        return list(resp.get("events") or [])

    def get_trace(self, trace_id: str) -> Dict[str, Any]:
        return self.call("GetTrace", {"trace_id": trace_id})

    def get_artifact(self, artifact_id: str) -> Dict[str, Any]:
        resp = self.call("GetArtifact", {"artifact_id": artifact_id})
        if isinstance(resp.get("data"), str):
            resp["data"] = decode_base64(resp["data"])
        return resp

    # --- SSE event stream ----------------------------------------------------

    def watch_events(
        self,
        since_seq: int = 0,
        *,
        reconnect: bool = True,
        min_backoff: float = 0.3,
        max_backoff: float = 5.0,
    ) -> Iterator[Dict[str, Any]]:
        """Yield events from /api/web/events/stream as snake_case dicts.

        Reconnects from the last delivered seq on network/5xx failures when
        reconnect=True; authentication/authorization HTTP errors raise
        CyberStrikeError. Break out of the generator to stop.
        """
        since = max(0, int(since_seq))
        backoff = max(0.05, float(min_backoff))
        max_backoff = max(backoff, float(max_backoff))
        while True:
            req = urllib.request.Request(
                f"{self.base_url}/api/web/events/stream?since={since}",
                headers=self._headers(event_stream=True),
                method="GET",
            )
            received = False
            try:
                resp = self._open(req, stream=True, timeout=None)
            except urllib.error.HTTPError as exc:
                try:
                    self._raise_http_error(exc)
                except CyberStrikeError as err:
                    if not reconnect or err.http_status in (400, 401, 403, 404):
                        raise
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                if not reconnect:
                    raise CyberStrikeError(f"event stream failed: {exc}", code="network") from exc
                time.sleep(backoff)
                backoff = min(max_backoff, backoff * 2)
                continue
            else:
                try:
                    data_lines: List[str] = []
                    for raw_line in resp:
                        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                        if not line:
                            if data_lines:
                                raw = "\n".join(data_lines)
                                data_lines = []
                                try:
                                    payload = json.loads(raw)
                                except json.JSONDecodeError:
                                    payload = None
                                if isinstance(payload, dict):
                                    event = _normalize(payload)
                                    seq = event.get("seq")
                                    try:
                                        seq_i = int(seq)
                                    except (TypeError, ValueError):
                                        seq_i = since + 1
                                    if seq_i > since:
                                        since = seq_i
                                    received = True
                                    backoff = max(0.05, float(min_backoff))
                                    yield event
                            continue
                        if line.startswith(":") or line.startswith("id:"):
                            continue
                        if line.startswith("data:"):
                            data_lines.append(line[5:].lstrip())
                except (urllib.error.URLError, TimeoutError, OSError) as exc:
                    if not reconnect:
                        raise CyberStrikeError(f"event stream interrupted: {exc}", code="network") from exc
                finally:
                    try:
                        resp.close()
                    except Exception:
                        pass
            if not reconnect:
                return
            if not received:
                time.sleep(backoff)
                backoff = min(max_backoff, backoff * 2)

    def events(self, since_seq: int = 0, **kwargs: Any) -> Iterator[Dict[str, Any]]:
        """Alias for watch_events()."""
        return self.watch_events(since_seq, **kwargs)
