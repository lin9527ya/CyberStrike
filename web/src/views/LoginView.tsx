import { useState } from 'react';
import { IconShield } from '../components/Icon';
import { useAppStore } from '../store';

export function LoginView() {
  const login = useAppStore((s) => s.login);
  const loginError = useAppStore((s) => s.loginError);
  const [token, setToken] = useState('');
  const [name, setName] = useState('web-operator');
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    if (!token.trim()) return;
    setBusy(true);
    try {
      await login(token.trim(), name.trim());
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex h-full items-center justify-center overflow-auto px-4 py-10">
      <div className="w-full max-w-[400px]">
        <div className="mb-6 flex flex-col items-center text-center">
          <span className="mb-3 flex h-11 w-11 items-center justify-center rounded-xl bg-accent text-white">
            <IconShield size={24} />
          </span>
          <h1 className="text-xl font-semibold tracking-tight">CyberStrike 操作工作台</h1>
          <p className="mt-1 text-[13px] text-muted">操作员登录</p>
        </div>
        <div className="card p-6" style={{ boxShadow: 'var(--shadow)' }}>
          <p className="mb-5 text-[12.5px] leading-5 text-muted">
            使用操作员引导令牌或访问令牌登录。纯人工模式不依赖 AI 或 agentd；严格 mTLS 模式下浏览器证书会自动登录。
          </p>
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              void submit();
            }}
          >
            <div>
              <label className="label" htmlFor="login-token">
                操作员令牌
              </label>
              <input
                id="login-token"
                data-testid="login-token"
                className="input"
                type="password"
                autoComplete="current-password"
                autoFocus
                required
                value={token}
                onChange={(e) => setToken(e.target.value)}
              />
            </div>
            <div>
              <label className="label" htmlFor="login-name">
                客户端名称
              </label>
              <input
                id="login-name"
                data-testid="login-name"
                className="input"
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            {loginError ? <div className="text-[12.5px] text-bad">{loginError}</div> : null}
            <button type="submit" className="btn btn-primary w-full" disabled={busy || !token.trim()}>
              {busy ? '登录中…' : '登录'}
            </button>
          </form>
        </div>
        <p className="mt-4 text-center text-[11.5px] text-muted">
          授权红队 / 渗透测试用途 · RoE 硬拒绝不可绕过
        </p>
      </div>
    </div>
  );
}
