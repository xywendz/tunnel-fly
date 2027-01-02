import { Component, useCallback, useEffect, useState, type ReactNode } from 'react'
import { api, clearSession, getRole, getToken, isAdmin, SESSION_EXPIRED_EVENT, setSession } from './api'
import Dashboard from './pages/Dashboard'
import Users from './pages/Users'
import Clients from './pages/Clients'
import Audit from './pages/Audit'
import Settings from './pages/Settings'

type Tab = 'dashboard' | 'users' | 'clients' | 'audit' | 'settings'

const NAV: { id: Tab; label: string }[] = [
  { id: 'dashboard', label: '总览' },
  { id: 'clients', label: '客户端' },
  { id: 'users', label: '用户管理' },
  { id: 'audit', label: '审计日志' },
  { id: 'settings', label: '系统设置' },
]

export interface PageProps {
  canEdit: boolean
  notify: (msg: string, isError?: boolean) => void
}

class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null }
  static getDerivedStateFromError(error: Error) { return { error } }
  render() {
    if (this.state.error) {
      return (
        <div className="card">
          <div className="alert err">页面渲染异常：{this.state.error.message}</div>
          <button className="btn" onClick={() => this.setState({ error: null })}>重试</button>
        </div>
      )
    }
    return this.props.children
  }
}

export default function App() {
  const [token, setToken] = useState(getToken())
  const [role, setRole] = useState(getRole())
  const [tab, setTab] = useState<Tab>('dashboard')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [loginErr, setLoginErr] = useState('')
  const [toast, setToast] = useState<{ msg: string; err: boolean } | null>(null)
  const [menuOpen, setMenuOpen] = useState(false)

  useEffect(() => {
    if (!toast) return
    const t = setTimeout(() => setToast(null), 4000)
    return () => clearTimeout(t)
  }, [toast])

  // Keep React state in sync when api.ts clears an expired session so we
  // immediately return to the login screen instead of issuing tokenless calls.
  useEffect(() => {
    const onExpired = () => {
      setToken('')
      setRole('')
      setLoginErr('登录已过期，请重新登录')
    }
    window.addEventListener(SESSION_EXPIRED_EVENT, onExpired)
    return () => window.removeEventListener(SESSION_EXPIRED_EVENT, onExpired)
  }, [])

  const notify = useCallback((msg: string, err = false) => setToast({ msg, err }), [])

  const doLogin = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setLoginErr('')
    try {
      const res = await api.login(username.trim(), password)
      setSession(res.access_token, res.role)
      setToken(res.access_token)
      setRole(res.role)
      setPassword('')
    } catch (err) {
      setLoginErr((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  if (!token) {
    return (
      <div className="login-wrap">
        <form className="login-card" onSubmit={doLogin}>
          <h1>TunnelFly</h1>
          <p className="sub">服务端管理控制台</p>
          {loginErr && <div className="alert err">{loginErr}</div>}
          <div className="field">
            <label>用户名</label>
            <input value={username} onChange={(e) => setUsername(e.target.value)} autoFocus autoComplete="username" required />
          </div>
          <div className="field">
            <label>密码</label>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
          </div>
          <button className="btn primary" style={{ width: '100%', marginTop: 8 }} disabled={busy}>
            {busy ? '登录中...' : '登录'}
          </button>
        </form>
        {toast && <div className={`toast ${toast.err ? 'err' : ''}`}>{toast.msg}</div>}
      </div>
    )
  }

  const canEdit = isAdmin() && !!role

  return (
    <div className="shell">
      <aside className={`sidebar ${menuOpen ? 'open' : ''}`}>
        <div className="brand">
          <img className="brand-logo" src="/logo.svg" alt="TunnelFly" />
          <div>
            <div className="brand-title">TunnelFly</div>
            <div className="brand-sub">Admin Console</div>
          </div>
          <button className="side-close" aria-label="关闭菜单" onClick={() => setMenuOpen(false)}>✕</button>
        </div>
        <nav className="nav">
          {NAV.map((n) => (
            <button key={n.id} className={tab === n.id ? 'active' : ''} onClick={() => { setTab(n.id); setMenuOpen(false) }}>
              {n.label}
            </button>
          ))}
        </nav>
        <div className="side-foot">
          <div>角色：<span className="role-pill">{role}</span></div>
          <button className="btn sm" onClick={() => { clearSession(); setToken(''); setRole(''); setMenuOpen(false) }}>退出登录</button>
        </div>
      </aside>
      {menuOpen && <div className="sidebar-mask" onClick={() => setMenuOpen(false)} />}
      <div className="main">
        <header className="topbar">
          <div className="topbar-left">
            <button className="menu-btn" aria-label="打开菜单" onClick={() => setMenuOpen(true)}>
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><path d="M4 6h16M4 12h16M4 18h16" /></svg>
            </button>
            <h2>{NAV.find((n) => n.id === tab)?.label}</h2>
          </div>
          <span className="muted topbar-sub">WSS + yamux 反向隧道 · 服务端 v0.1</span>
        </header>
        <main className="content">
          <ErrorBoundary key={tab}>
            {tab === 'dashboard' && <Dashboard canEdit={canEdit} notify={notify} />}
            {tab === 'clients' && <Clients canEdit={canEdit} notify={notify} />}
            {tab === 'users' && <Users canEdit={canEdit} notify={notify} />}
            {tab === 'audit' && <Audit canEdit={canEdit} notify={notify} />}
            {tab === 'settings' && <Settings canEdit={canEdit} notify={notify} />}
          </ErrorBoundary>
        </main>
      </div>
      {toast && <div className={`toast ${toast.err ? 'err' : ''}`}>{toast.msg}</div>}
    </div>
  )
}
