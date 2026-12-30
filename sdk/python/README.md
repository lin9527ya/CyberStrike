# CyberStrike Python SDK

零第三方依赖的 Python 客户端（仅标准库），通过 Teamserver 的 Web Connect-JSON
入口（默认 `http://127.0.0.1:7446`）调用一元 RPC，并通过
`/api/web/events/stream` 订阅 SSE 事件流。Teamserver 不需要 AI/agentd；与
`c2ctl` 使用同一个运营令牌或命名账户令牌。

## 安装 / 使用

无需安装即可从仓库运行：

```bash
PYTHONPATH=sdk/python python -m cyberstrike login \
  --url http://127.0.0.1:7446 --token devtoken --save
PYTHONPATH=sdk/python python -m cyberstrike sessions
PYTHONPATH=sdk/python python -m cyberstrike events --limit 5
```

或设置 `PYTHONPATH=sdk/python` 后在脚本中：

```python
from cyberstrike import Client

client = Client.login("http://127.0.0.1:7446", "devtoken", "my-script")
print(client.list_sessions())

task = client.run_task("<session_id>", "linux.whoami", {}, timeout=30, raise_on_error=True)
print(task["state"])
```

## 凭据

`Client.login(..., save_path=...)` / `client.save_credentials()` 写入
`$CYBERSTRIKE_PYTHON_CREDENTIALS` 或 `$XDG_CONFIG_HOME/cyberstrike/python_credentials.json`
（默认 `~/.config/cyberstrike/python_credentials.json`，权限尽量 0600）。
它与 `c2ctl` 的 gRPC 凭据文件分离，因为 Python SDK 连接的是 Web 端口。使用
HTTPS/Web mTLS 时可直接传入 `cert_file/key_file/ca_file` 或写入对应凭据字段。

## 说明

- 请求字段可用 `snake_case`（protojson 同时接受 proto 字段名与 JSON 名）；
  响应统一转换为 `snake_case` 嵌套字典。
- `bytes` 字段按 Connect-JSON 约定为 base64 字符串：`create_task` 自动编码
  `params_json`；`get_artifact` 将 `data` 解码为 `bytes`；任务结果可用
  `cyberstrike.decode_base64(task["result_payload"])` 解码。
- `watch_events()` 是阻塞生成器，网络错误/5xx 默认从最后 `seq` 重连；401/403
  等认证错误直接抛出 `CyberStrikeError`。`run_task(..., raise_on_error=True)`
  在非 `TASK_STATE_COMMITTED` 终态抛出 `TaskError`。
- 本 SDK 仅封装 Web/Connect-JSON 暴露的一元 RPC 与 SSE；gRPC 双向流
  `Tunnel`/`Pty` 不在其中，请使用 `c2ctl` 或 Go SDK。

运行测试：

```bash
PYTHONPATH=sdk/python python -m unittest discover -s sdk/python/tests -v
```
