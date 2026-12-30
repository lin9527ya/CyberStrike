from __future__ import annotations

import base64
import json
import os
import sys
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cyberstrike import (  # noqa: E402
    Client,
    Credentials,
    CyberStrikeError,
    TaskError,
    TaskRequest,
    decode_base64,
)


STATE = {
    "auth": [],
    "requests": [],
    "task_mode": "ok",
    "get_task_calls": 0,
    "sse_since": [],
    "fail_list_tasks": False,
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: A003 - silence test server
        return

    def _json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n) if n else b"{}"
        return json.loads(raw.decode("utf-8")) if raw else {}

    def do_POST(self):  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        method = parsed.path.rsplit("/", 1)[-1]
        body = self._body()
        auth = self.headers.get("Authorization", "")
        STATE["auth"].append(auth)
        STATE["requests"].append({"method": method, "body": body, "auth": auth})
        if method == "Login":
            if body.get("token") != "op-token":
                return self._json(401, {"code": "unauthenticated", "message": "bad operator token"})
            return self._json(200, {"accessToken": "access-1", "expiresAt": "2035-01-01T00:00:00Z"})
        if auth != "Bearer access-1":
            return self._json(401, {"code": "unauthenticated", "message": "missing token"})
        if method == "GetServerInfo":
            return self._json(200, {"serverId": "srv-py", "version": "test"})
        if method == "ListSessions":
            sessions = [{"sessionId": "s1", "hostname": "host-1", "state": "ONLINE", "listenerId": "l1"}]
            if body.get("include_closed"):
                sessions.append({"sessionId": "s2", "hostname": "host-2", "state": "CLOSED"})
            return self._json(200, {"sessions": sessions})
        if method == "ListTasks":
            if STATE["fail_list_tasks"]:
                return self._json(412, {"code": "failed_precondition", "message": "lease required"})
            return self._json(200, {"tasks": [{"taskId": "t-list", "sessionId": body.get("session_id", ""), "state": "TASK_STATE_COMMITTED"}]})
        if method == "CreateTask":
            self.last_create = body
            return self._json(200, {"task": {"taskId": "t-1", "sessionId": body["session_id"], "capabilityId": body["capability_id"], "state": "TASK_STATE_QUEUED", "traceId": body["trace_id"]}})
        if method == "GetTask":
            STATE["get_task_calls"] += 1
            if STATE["task_mode"] == "rejected":
                return self._json(200, {"task": {"taskId": body["task_id"], "state": "TASK_STATE_REJECTED_POLICY", "errorCode": 2, "errorDetail": "opsec.noise.high_denied"}})
            call = STATE["get_task_calls"]
            if call == 1:
                task = {"taskId": body["task_id"], "state": "TASK_STATE_RUNNING", "sessionId": "s1"}
            else:
                task = {"taskId": body["task_id"], "state": "TASK_STATE_COMMITTED", "sessionId": "s1", "resultPayload": base64.b64encode(b'{"username":"alice"}').decode(), "resultPayloadType": "google.protobuf.Struct"}
            return self._json(200, {"task": task})
        if method == "ListApprovals":
            return self._json(200, {"approvals": [{"approvalId": "a1", "taskId": "t-pending", "capabilityId": "linux.cred_collect", "state": "PENDING"}]})
        if method == "DecideApproval":
            state = "TASK_STATE_QUEUED" if body.get("approve") else "TASK_STATE_REJECTED_HUMAN"
            return self._json(200, {"task": {"taskId": body.get("task_id"), "state": state}})
        if method == "GetArtifact":
            return self._json(200, {"artifactId": body.get("artifact_id"), "mimeType": "text/plain", "sizeBytes": "5", "data": base64.b64encode(b"hello").decode()})
        if method == "ListEvents":
            return self._json(200, {"events": [{"seq": "1", "topic": "session.online"}]})
        return self._json(404, {"code": "not_found", "message": f"unknown method {method}"})

    def do_GET(self):  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/api/web/events/stream":
            return self._json(404, {"code": "not_found", "message": "no route"})
        if self.headers.get("Authorization") != "Bearer access-1":
            return self._json(401, {"code": "unauthenticated", "message": "missing token"})
        qs = urllib.parse.parse_qs(parsed.query)
        since = int(qs.get("since", ["0"])[0])
        STATE["sse_since"].append(since)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Connection", "close")
        self.end_headers()
        if since == 0:
            self.wfile.write(b"id: 1\ndata: {\"seq\":\"1\",\"topic\":\"session.online\",\"aggregateType\":\"session\",\"aggregateId\":\"s1\"}\n\n")
            self.wfile.write(b"id: 2\ndata: {\"seq\":\"2\",\"topic\":\"task.committed\",\"aggregateType\":\"task\",\"aggregateId\":\"t-1\"}\n\n")
        self.wfile.flush()
        self.close_connection = True


class PythonSDKTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        STATE["auth"].clear()
        STATE["requests"].clear()
        STATE["task_mode"] = "ok"
        STATE["get_task_calls"] = 0
        STATE["sse_since"].clear()
        STATE["fail_list_tasks"] = False

    def _client(self) -> Client:
        return Client.login(self.url, "op-token", "py-test")

    def test_login_credentials_and_sessions(self):
        tmp = Path(self.tmp_dir()) / "nested" / "creds.json"
        client = Client.login(self.url, "op-token", "py-test", save_path=tmp)
        self.assertEqual(client.access_token, "access-1")
        raw = json.loads(tmp.read_text())
        self.assertEqual(raw["access_token"], "access-1")
        self.assertEqual(raw["operator"], "py-test")
        if os.name != "nt":
            self.assertEqual(tmp.stat().st_mode & 0o077, 0)
        loaded = Credentials.load(tmp)
        self.assertEqual(loaded.base_url, self.url)
        client2 = Client.from_credentials(tmp)
        sessions = client2.list_sessions(include_closed=True)
        self.assertEqual([s["session_id"] for s in sessions], ["s1", "s2"])
        info = client2.server_info()
        self.assertEqual(info["server_id"], "srv-py")
        self.assertIn("Bearer access-1", STATE["auth"])

    def tmp_dir(self) -> str:
        import tempfile

        d = tempfile.mkdtemp(prefix="cs-py-sdk-")
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        return d

    def test_task_request_encoding_and_run_task(self):
        client = self._client()
        task = client.run_task(
            "s1", "linux.whoami", {"path": "/tmp"}, interval=0.01, timeout=2.0, fencing_token=9
        )
        self.assertEqual(task["state"], "TASK_STATE_COMMITTED")
        self.assertEqual(base64.b64decode(task["result_payload"]).decode(), '{"username":"alice"}')
        create = [r for r in STATE["requests"] if r["method"] == "CreateTask"][0]["body"]
        self.assertEqual(base64.b64decode(create["params_json"]).decode(), '{"path":"/tmp"}')
        self.assertTrue(create["idempotency_key"])
        self.assertTrue(create["trace_id"])
        self.assertEqual(create["fencing_token"], "9")
        self.assertFalse(create["force"])
        req = TaskRequest(session_id="s1", capability_id="linux.ls", params="{}", force=True, envelope_id="env-1")
        payload = req.to_payload()
        self.assertEqual(base64.b64decode(payload["params_json"]).decode(), "{}")
        self.assertTrue(payload["force"])
        self.assertEqual(payload["envelope_id"], "env-1")

    def test_run_task_raise_on_error(self):
        client = self._client()
        STATE["task_mode"] = "rejected"
        with self.assertRaises(TaskError) as ctx:
            client.run_task("s1", "linux.exec", {"argv": ["id"]}, interval=0.01, timeout=2.0, raise_on_error=True)
        self.assertEqual(ctx.exception.task["state"], "TASK_STATE_REJECTED_POLICY")
        self.assertIn("opsec.noise.high_denied", str(ctx.exception))

    def test_approvals_artifact_and_error_mapping(self):
        client = self._client()
        approvals = client.list_approvals()
        self.assertEqual(approvals[0]["task_id"], "t-pending")
        reject = client.reject("t-pending", "no")
        self.assertEqual(reject["state"], "TASK_STATE_REJECTED_HUMAN")
        approve = client.approve("t-pending", "ok")
        self.assertEqual(approve["state"], "TASK_STATE_QUEUED")
        decide = [r for r in STATE["requests"] if r["method"] == "DecideApproval"]
        self.assertEqual(decide[0]["body"]["reason"], "no")
        self.assertFalse(decide[0]["body"]["approve"])
        self.assertTrue(decide[1]["body"]["approve"])
        artifact = client.get_artifact("a1")
        self.assertEqual(artifact["data"], b"hello")
        self.assertEqual(artifact["mime_type"], "text/plain")

        STATE["fail_list_tasks"] = True
        with self.assertRaises(CyberStrikeError) as ctx:
            client.list_tasks("s1")
        self.assertEqual(ctx.exception.code, "failed_precondition")
        self.assertEqual(ctx.exception.http_status, 412)
        self.assertIn("lease required", str(ctx.exception))

    def test_watch_events_sse(self):
        client = self._client()
        events = list(client.watch_events(0, reconnect=False))
        self.assertEqual([e["seq"] for e in events], ["1", "2"])
        self.assertEqual(events[0]["topic"], "session.online")
        self.assertEqual(events[0]["aggregate_type"], "session")
        self.assertEqual(STATE["sse_since"], [0])
        # Server closes the stream after sending; a non-reconnecting watcher returns.
        listed = client.list_events(0, 10)
        self.assertEqual(listed[0]["topic"], "session.online")
        self.assertEqual(decode_base64(base64.b64encode(b"abc").decode()), b"abc")


if __name__ == "__main__":
    unittest.main()
