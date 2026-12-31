import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { Events } from '@wailsio/runtime'
import {
  AgentService, ControlledEnd, ServiceResult, SystemService, UpdateService,
  VisitorConfig, VisitorService, VisitorTarget, VisitorTargets,
} from '../bindings/tunnel-client/desktop'
import './styles.css'

type Tab = 'system' | 'agent' | 'visitor' | 'logs'

interface RouteRow {
  route_id?: number; name: string; cidr: string; port_policy: string
  ports?: string; enabled: boolean
}
interface ListenerRow { listen: string; target: string }
interface EndRow { name: string; token: string; routes: RouteRow[] }
interface AgentStatus { running: boolean; client_id: number; detail: string; error?: string }
interface SysStatus { logged_in: boolean; username: string; role: string; error?: string }
interface TargetRow { id: string; name: string; token: string }
type VisitorResult = ServiceResult & { logs?: string[] }
interface ServiceStatus {
  running: boolean; connected?: boolean; target_id?: string
  mode?: string; server?: string; route_count?: number; local_addrs?: string[]; tun?: string
}

const emptySysStatus: SysStatus = { logged_in: false, username: '', role: '' }
const emptyAgentStatus: AgentStatus = { running: false, client_id: 0, detail: '未运行' }
const newId = () => (typeof crypto !== 'undefined' && crypto.randomUUID)
  ? crypto.randomUUID()
  : `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
const randomToken = () => {
  const bytes = new Uint8Array(16)
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(bytes)
  else for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256)
  return 'tkn_' + Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

// Compact "?" explanation: shows on hover, can be pinned by clicking.
function Hint({ text }: { text: string }) {
  const [hover, setHover] = useState(false)
  const [pinned, setPinned] = useState(false)
  const wrap = useRef<HTMLSpanElement | null>(null)
  useEffect(() => {
    if (!pinned) return
    const close = (e: MouseEvent) => {
      if (wrap.current && !wrap.current.contains(e.target as Node)) setPinned(false)
    }
    document.addEventListener('mousedown', close)
    return () => document.removeEventListener('mousedown', close)
  }, [pinned])
  const visible = hover || pinned
  return (
    <span ref={wrap} className={`hint-wrap ${pinned ? 'pinned' : ''}`}
      onMouseEnter={() => setHover(true)} onMouseLeave={() => setHover(false)}>
      <span className="hint-dot" role="button" tabIndex={0} aria-label="功能说明"
        onClick={(e) => { e.stopPropagation(); setPinned((v) => !v) }}>?</span>
      {visible && <span className="hint-pop">{text}</span>}
    </span>
  )
}

function Section({ title, hint, defaultOpen = false, right, children, className = '' }: {
  title: string; hint?: string; defaultOpen?: boolean; right?: ReactNode; children: ReactNode; className?: string
}) {
  const [open, setOpen] = useState(defaultOpen)
  return (
    <div className={`card ${className}`}>
      <div className="card-head plain" style={{ marginBottom: open ? 10 : 0 }}>
        <div className="section-title">
          <button className="collapse-btn" onClick={() => setOpen(!open)} title={open ? '收起' : '展开'}>{open ? '▾' : '▸'}</button>
          <h3>{title}</h3>
          {hint && <Hint text={hint} />}
        </div>
        {right}
      </div>
      {open && children}
    </div>
  )
}

export default function App() {
  const [tab, setTab] = useState<Tab>('system')
  const [sys, setSys] = useState({ server_address: 'wss://127.0.0.1:8443', username: '', password: '', remember: true })
  const [sysStatus, setSysStatus] = useState<SysStatus>(emptySysStatus)
  const [loginUser, setLoginUser] = useState('')
  const [loginPass, setLoginPass] = useState('')

  const [end, setEnd] = useState<EndRow>({ name: '', token: '', routes: [] })
  const [agentStatus, setAgentStatus] = useState<AgentStatus>(emptyAgentStatus)

  const [visitor, setVisitor] = useState<VisitorConfig>(new VisitorConfig())
  const [targets, setTargets] = useState<VisitorTargets>(new VisitorTargets())
  const [visitorStatus, setVisitorStatus] = useState<VisitorResult | null>(null)
  const [installCmd, setInstallCmd] = useState('')
  const [installing, setInstalling] = useState(false)
  const [switching, setSwitching] = useState(false)

  const [appVersion, setAppVersion] = useState('')
  const [logs, setLogs] = useState<string[]>([])
  const [logFilter, setLogFilter] = useState('')
  const [autoScroll, setAutoScroll] = useState(true)
  const [toast, setToast] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const logEnd = useRef<HTMLDivElement | null>(null)
  const prevVisitorOk = useRef<boolean | null>(null)

  // Error messages stay visible until a later successful operation clears them
  // (or the user explicitly closes them); only success toasts auto-dismiss.
  const notify = useCallback((msg: string, err = false) => {
    if (err) {
      setErrorMsg(msg)
      return
    }
    setErrorMsg(null)
    setToast(msg)
  }, [])
  useEffect(() => {
    if (!toast) return
    const t = setTimeout(() => setToast(null), 4500)
    return () => clearTimeout(t)
  }, [toast])

  const run = async (fn: () => Promise<unknown>, okMsg?: string) => {
    try {
      const res = await fn()
      setErrorMsg(null)
      if (okMsg) notify(okMsg)
      return res
    } catch (e) {
      notify(String(e), true)
      return null
    }
  }

  const pushLogLines = useCallback((lines?: string[]) => {
    if (!lines?.length) return
    const ts = new Date().toLocaleTimeString()
    setLogs((prev) => [...prev.slice(-600), ...lines.map((l) => `${ts} ${l}`)])
  }, [])

  useEffect(() => {
    SystemService.Load().then((s) => {
      setSys({ ...s })
      setLoginUser(s.username || '')
      setLoginPass(s.password || '')
      if (s.server_address && s.username && s.password) {
        SystemService.Login(s.username, s.password).then((r) => {
          if (!r.ok) notify(r.message || '自动登录失败', true)
        }).catch(() => {})
      }
    }).catch((e) => notify(String(e), true))
    SystemService.Status().then((s) => setSysStatus({ ...s })).catch(() => {})
    SystemService.GetEnd().then((e) => setEnd({ ...e, routes: (e.routes || []) as unknown as RouteRow[] })).catch(() => {})
    SystemService.GetVisitor().then((v) => setVisitor(new VisitorConfig(v))).catch(() => {})
    SystemService.GetVisitorTargets().then((vt) => setTargets(new VisitorTargets(vt))).catch(() => {})
    VisitorService.InstallCommand().then(setInstallCmd).catch(() => {})
    UpdateService.Version().then(setAppVersion).catch(() => {})

    Events.On('log', (ev: unknown) => {
      const data = (ev as { data?: unknown })?.data
      pushLogLines([String(data ?? '')])
    })
    Events.On('system-status', (ev: unknown) => {
      const data = (ev as { data?: unknown })?.data
      if (data) setSysStatus({ ...(data as SysStatus) })
    })

    const poll = () => {
      AgentService.Status().then((s) => setAgentStatus({ ...s })).catch(() => {})
      VisitorService.GetStatus()
        .then((r) => {
          const res = new ServiceResult(r) as VisitorResult
          pushLogLines(res.logs)
          setVisitorStatus(res)
        })
        .catch((e) => setVisitorStatus(new ServiceResult({ ok: false, message: String(e) })))
    }
    poll()
    const timer = setInterval(poll, 3000)
    return () => clearInterval(timer)
  }, [notify, pushLogLines])

  useEffect(() => { if (autoScroll) logEnd.current?.scrollIntoView() }, [logs, autoScroll, logFilter])

  // Also clear a sticky error when the privileged service IPC recovers on its own.
  useEffect(() => {
    const ok = visitorStatus?.ok
    if (prevVisitorOk.current === false && ok === true) setErrorMsg(null)
    prevVisitorOk.current = ok ?? null
  }, [visitorStatus?.ok])

  const updateSys = (patch: Partial<typeof sys>) => setSys((s) => ({ ...s, ...patch }))
  const updateEnd = (patch: Partial<EndRow>) => setEnd((e) => ({ ...e, ...patch }))
  const login = async () => {
    const saved = await run(() => SystemService.Save({ ...sys, username: loginUser, password: loginPass } as never))
    if (saved === null) return
    const res = await run(() => SystemService.Login(loginUser, loginPass))
    if (res) {
      const r = res as { ok: boolean; message: string }
      notify(r.message || (r.ok ? '登录成功' : '登录失败'), !r.ok)
      setSys((s) => ({ ...s, username: loginUser, password: loginPass }))
    }
  }
  const logout = () => run(() => SystemService.Logout(), '已停止会话与被控端（本地凭据仍保留，下次启动自动登录）')

  const saveEnd = () => run(() => SystemService.SaveEnd(end as unknown as ControlledEnd), '被控端配置已保存（token 经 DPAPI 加密）')
  const startAgent = async () => {
    const saved = await run(() => SystemService.SaveEnd(end as unknown as ControlledEnd))
    if (saved === null) return
    const res = await run(() => AgentService.Start(end as unknown as ControlledEnd), '被控端已连接服务端')
    if (res !== null) {
      const st = await AgentService.Status()
      setAgentStatus({ ...st })
    }
  }
  const stopAgent = async () => {
    await run(() => AgentService.Stop(), '被控端已停止')
    const st = await AgentService.Status()
    setAgentStatus({ ...st })
  }
  const setRouteRow = (i: number, patch: Partial<RouteRow>) =>
    updateEnd({ routes: (end.routes || []).map((r, j) => j === i ? { ...r, ...patch } : r) })

  // ---- Visitor targets ----
  const targetRows = (targets.targets || []) as unknown as TargetRow[]
  const saveTargets = (vt: VisitorTargets, msg?: string) =>
    run(() => SystemService.SaveVisitorTargets(vt), msg)
  const patchTarget = (id: string, patch: Partial<TargetRow>) =>
    setTargets((t) => new VisitorTargets({
      ...t,
      targets: (t.targets || []).map((x) => x.id === id ? { ...x, ...patch } : x) as never,
    }))
  const addTarget = () => {
    const t = new VisitorTarget({ id: newId(), name: '', token: '' })
    setTargets((prev) => new VisitorTargets({
      targets: [...(prev.targets || []), t] as never,
      selected: prev.selected || t.id,
    }))
  }
  const removeTarget = async (id: string) => {
    if (switching) return
    if (runningTargetId === id) {
      await disconnect(true)
    }
    const nextTargets = targetRows.filter((t) => t.id !== id)
    const next = new VisitorTargets({
      targets: nextTargets as never,
      selected: targets.selected === id ? (nextTargets[0]?.id || '') : targets.selected,
    })
    setTargets(next)
    await saveTargets(next, '已删除访问端被控端')
  }
  const disconnect = async (silent = false) => {
    if (switching) return
    setSwitching(true)
    try {
      const res = await run(() => VisitorService.Stop())
      if (res) {
        const r = res as VisitorResult
        pushLogLines(r.logs)
        setVisitorStatus(r)
        if (!silent) notify(r.message || '已断开连接', !r.ok)
      }
    } finally {
      setSwitching(false)
    }
  }

  const connectTarget = async (id: string) => {
    if (switching) return
    setSwitching(true)
    try {
      // Only one controlled end may be active: always stop the running engine
      // (and clear its split routes) before connecting to a new target.
      if (vStatus?.running) {
        const stopped = await run(() => VisitorService.Stop())
        if (!stopped) return
        const sr = stopped as VisitorResult
        pushLogLines(sr.logs)
        setVisitorStatus(sr)
        if (!sr.ok) {
          notify(sr.message || '断开旧连接失败，已取消切换', true)
          return
        }
      }
      const next = new VisitorTargets({ ...targets, selected: id })
      setTargets(next)
      const saved = await saveTargets(next)
      if (saved === null) return
      const res = await run(() => VisitorService.StartTarget(id))
      if (res) {
        const r = res as VisitorResult
        pushLogLines(r.logs)
        setVisitorStatus(r)
        notify(r.message || '访问端已启动', !r.ok)
      }
    } finally {
      setSwitching(false)
    }
  }

  const updateVisitor = (patch: Partial<VisitorConfig>) => setVisitor((v) => new VisitorConfig({ ...v, ...patch }))
  const saveVisitor = () => run(() => SystemService.SaveVisitor(new VisitorConfig(visitor)), '访问端参数已保存')
  const setListenerRow = (i: number, patch: Partial<ListenerRow>) =>
    setVisitor((v) => new VisitorConfig({
      ...v,
      local_listeners: (v.local_listeners || []).map((r, j) => j === i ? { ...r, ...patch } : r) as never,
    }))
  const cleanupRoutes = async () => {
    const res = await run(() => VisitorService.CleanupRoutes())
    if (res) {
      const r = res as VisitorResult
      pushLogLines(r.logs)
      setVisitorStatus(r)
      notify(r.message, !r.ok)
    }
  }
  const installService = async () => {
    setInstalling(true)
    const res = await run(() => VisitorService.InstallService(), '特权服务已安装并就绪')
    setInstalling(false)
    if (res !== null) {
      VisitorService.GetStatus().then((r) => setVisitorStatus(new ServiceResult(r))).catch(() => {})
    }
  }

  const vStatus = visitorStatus?.status as ServiceStatus | undefined
  const vRoutes = visitorStatus?.routes || []
  // The privileged service reports which target it actually started; never
  // infer the active connection from the locally selected row alone.
  const runningTargetId = vStatus?.running ? (vStatus.target_id || targets.selected) : ''
  const connectedTargetId = vStatus?.connected ? runningTargetId : ''
  const selectedTarget = targetRows.find((t) => t.id === runningTargetId || t.id === targets.selected)
  const visibleLogs = logFilter.trim()
    ? logs.filter((l) => l.toLowerCase().includes(logFilter.trim().toLowerCase()))
    : logs

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand"><div className="brand-logo">T</div><div>
          <div className="brand-title">TunnelFly</div><div className="brand-sub">Windows Desktop</div>
        </div></div>
        <nav className="nav">
          {([['system', '系统配置 / 登录'], ['agent', '被控端 Agent'], ['visitor', '访问端 Visitor'], ['logs', '实时日志']] as [Tab, string][])
            .map(([id, label]) => (
              <button key={id} className={tab === id ? 'active' : ''} onClick={() => setTab(id)}>{label}</button>
            ))}
        </nav>
        <div className="side-foot">
          <div>服务端地址</div>
          <div className="mono" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', cursor: 'pointer', color: '#cbd5e1' }}
            onClick={() => setTab('system')} title={sys.server_address}>{sys.server_address}</div>
          <div style={{ marginTop: 8 }}>关闭窗口最小化到托盘，后台隧道继续运行。</div>
          <div className="row" style={{ marginTop: 10 }}>
            <button className="btn sm" onClick={() => run(() => UpdateService.Check(), '已发起更新检查，请在更新窗口查看结果')}>检查更新</button>
            <span>{appVersion || 'dev'}</span>
          </div>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <h2>{{ system: '系统配置 / 登录', agent: '被控端 Agent', visitor: '访问端 Visitor', logs: '实时日志' }[tab]}</h2>
          <div className="row">
            <span className={`status-pill link ${sysStatus.logged_in ? 'ok' : 'err'}`}
              onClick={() => setTab('system')} title={sysStatus.error || '点击前往系统配置'}>
              <span className="status-dot" />{sysStatus.logged_in ? `已登录 ${sysStatus.username}` : '未登录'}
            </span>
            <span className={`status-pill ${agentStatus.client_id ? 'ok' : agentStatus.error ? 'err' : ''}`}
              title={agentStatus.detail}>
              <span className="status-dot" />Agent {agentStatus.client_id ? `#${agentStatus.client_id}` : agentStatus.error ? '失败' : '未运行'}
            </span>
            <span className={`status-pill ${vStatus?.connected ? 'ok' : vStatus?.running ? 'warn' : ''}`} title={visitorStatus?.message || ''}>
              <span className="status-dot" />Visitor {vStatus?.connected ? '已连接' : vStatus?.running ? '重连中' : '未运行'}
            </span>
          </div>
        </header>

        <main className="content">
          {tab === 'system' && (
            <div className="card">
              <div className="card-head">
                <div className="section-title"><h3>系统配置与登录</h3><Hint text="服务端地址全局生效，TLS 证书内嵌于客户端无需配置。用户名和密码经 Windows DPAPI 加密保存在本机，启动后自动登录；登录成功后自动启动本机被控端并在管理端上线，Agent 与访问端共用此会话。" /></div>
                <div className="row">
                  <button className="btn primary" onClick={login}>保存并登录</button>
                  {sysStatus.logged_in && <button className="btn danger" onClick={logout}>退出登录</button>}
                </div>
              </div>
              <div className="field"><label>服务端地址（wss://，全局生效）</label>
                <input value={sys.server_address} onChange={(e) => updateSys({ server_address: e.target.value })} placeholder="wss://server.example.com:8443" />
              </div>
              <div className="grid-2">
                <div className="field compact"><label>用户名</label>
                  <input value={loginUser} onChange={(e) => setLoginUser(e.target.value)} placeholder="admin" />
                </div>
                <div className="field compact"><label>密码</label>
                  <input type="password" value={loginPass} onChange={(e) => setLoginPass(e.target.value)} placeholder="输入密码" />
                </div>
              </div>
              {sysStatus.error && <div className="alert err" style={{ marginBottom: 0, marginTop: 6 }}>{sysStatus.error}</div>}
            </div>
          )}

          {tab === 'agent' && (
            <>
              {!sysStatus.logged_in && <div className="alert err">
                尚未登录用户账号：请先在「系统配置 / 登录」页配置服务端地址并登录，再启动被控端。
                {sysStatus.error ? `（${sysStatus.error}）` : ''}
                <button className="btn sm" style={{ marginLeft: 10 }} onClick={() => setTab('system')}>前往系统配置</button>
              </div>}
              {agentStatus.error && <div className="alert err">{agentStatus.detail}</div>}

              <div className="card">
                <div className="card-head">
                  <div className="section-title"><h3>客户端身份</h3><Hint text="一个客户端只运行一个被控端 Agent。配对 Token 由本页自行设置或一键生成，启动后上报服务端并绑定到此被控端（先到先得）；访问端输入同一 Token 即可连接，无需管理端签发。" /></div>
                  <div className="row">
                    {agentStatus.client_id ? <span className="mono muted">ClientID #{agentStatus.client_id}</span> : null}
                    {agentStatus.running
                      ? <button className="btn danger" onClick={stopAgent}>停止</button>
                      : <button className="btn primary" onClick={startAgent}>保存并启动</button>}
                  </div>
                </div>
                <div className="grid-2">
                  <div className="field compact"><label>客户端名称</label>
                    <input value={end.name} onChange={(e) => updateEnd({ name: e.target.value })} placeholder="默认 windows-desktop" />
                  </div>
                  <div className="field compact"><label>配对 Token</label>
                    <div className="row">
                      <input className="mono" value={end.token} onChange={(e) => updateEnd({ token: e.target.value })} placeholder="手填或点击随机生成" style={{ flex: 1, minWidth: 140 }} />
                      <button className="btn sm" onClick={() => updateEnd({ token: randomToken() })}>随机生成</button>
                      <button className="btn sm" onClick={() => { navigator.clipboard?.writeText(end.token); notify('配对 token 已复制') }} disabled={!end.token}>复制</button>
                      <button className="btn sm" onClick={saveEnd}>仅保存</button>
                    </div>
                  </div>
                </div>
              </div>

              <div className="card">
                <div className="card-head">
                  <div className="section-title"><h3>可访问网段（{(end.routes || []).length}）</h3><Hint text="声明该被控端可访问的内网 CIDR 与端口策略，启动后上报服务端并下发给持有同一配对 Token 的访问端；禁止 0.0.0.0/0，前缀长度需 ≥ 8。修改网段后请重启被控端以重新上报。" /></div>
                  <button className="btn sm" onClick={() => updateEnd({
                    routes: [...(end.routes || []), { name: '', cidr: '192.168.1.0/24', port_policy: 'all', ports: '', enabled: true }],
                  })}>+ 添加网段</button>
                </div>
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>名称</th><th>CIDR</th><th>端口策略</th><th>端口范围</th><th>启用</th><th>操作</th></tr></thead>
                    <tbody>
                      {(end.routes || []).map((r, i) => (
                        <tr key={i}>
                          <td><input value={r.name} onChange={(e) => setRouteRow(i, { name: e.target.value })} /></td>
                          <td><input className="mono" value={r.cidr} onChange={(e) => setRouteRow(i, { cidr: e.target.value })} /></td>
                          <td><select value={r.port_policy} onChange={(e) => setRouteRow(i, { port_policy: e.target.value })}>
                            <option value="all">all</option><option value="allow">allow</option><option value="deny">deny</option>
                          </select></td>
                          <td><input className="mono" value={r.ports || ''} onChange={(e) => setRouteRow(i, { ports: e.target.value })} placeholder="22,80,8000-9000" /></td>
                          <td><input type="checkbox" checked={r.enabled} onChange={(e) => setRouteRow(i, { enabled: e.target.checked })} /></td>
                          <td><button className="btn sm danger" onClick={() => updateEnd({ routes: (end.routes || []).filter((_, j) => j !== i) })}>删除</button></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                {(end.routes || []).length === 0 && <div className="muted" style={{ padding: 8 }}>尚未声明网段</div>}
              </div>
            </>
          )}

          {tab === 'visitor' && (
            <>
              {!sysStatus.logged_in && <div className="alert err">
                尚未登录用户账号：请先在「系统配置 / 登录」页配置服务端地址并登录，再启动访问端代理。
                <button className="btn sm" style={{ marginLeft: 10 }} onClick={() => setTab('system')}>前往系统配置</button>
              </div>}

              <div className="card">
                <div className="card-head">
                  <div className="section-title"><h3>目标被控端</h3><Hint text="输入被控端 Agent 自行设置并上报的配对 Token，任意已登录用户均可连接该被控端；同一时刻只能连接一个被控端，切换目标时会自动断开旧连接并清理其分流路由。" /></div>
                  <div className="row">
                    <button className="btn sm primary" onClick={addTarget}>+ 添加被控端</button>
                    <button className="btn sm" onClick={() => saveTargets(new VisitorTargets(targets), '目标被控端列表已保存（token 经 DPAPI 加密）')}>保存列表</button>
                  </div>
                </div>
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>名称</th><th>配对 Token</th><th>状态</th><th>操作</th></tr></thead>
                    <tbody>
                      {targetRows.map((t) => {
                        const selected = targets.selected === t.id
                        const active = connectedTargetId === t.id
                        const reconnecting = runningTargetId === t.id && !active
                        return (
                          <tr key={t.id} className={(active || reconnecting || selected) ? 'selected-row' : ''}>
                            <td><input value={t.name} onChange={(e) => patchTarget(t.id, { name: e.target.value })} placeholder="例如：办公室主机" /></td>
                            <td><input className="mono" type="password" value={t.token} onChange={(e) => patchTarget(t.id, { token: e.target.value })} placeholder="被控端上报的配对 token" /></td>
                            <td><span className={`status-pill ${active ? 'ok' : reconnecting ? 'warn' : ''}`}>{active ? '当前连接' : reconnecting ? '被控端离线 / 重连中' : '未连接'}</span></td>
                            <td><div className="row">
                              {runningTargetId === t.id
                                ? <button className="btn sm danger" onClick={() => disconnect()} disabled={switching}>断开连接</button>
                                : <button className="btn sm primary" onClick={() => connectTarget(t.id)} disabled={switching}>连接</button>}
                              <button className="btn sm danger" onClick={() => removeTarget(t.id)} disabled={switching}>删除</button>
                            </div></td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
                {targetRows.length === 0 && <div className="muted" style={{ padding: 8 }}>尚未添加目标被控端，点击「+ 添加被控端」填写名称与配对 token。</div>}
              </div>

              <div className="card">
                <div className="card-head">
                  <div className="section-title"><h3>特权服务状态</h3><Hint text="主机流量代理由 LocalSystem 特权服务 TunnelFlyVisitor 创建 WinTUN 适配器与分流路由，GUI 通过受 ACL 保护的命名管道控制它；GUI 本身无需管理员权限。" /></div>
                  <div className="row">
                    <span className={`status-pill ${installing ? '' : visitorStatus?.ok ? 'ok' : 'err'}`}>{installing ? '安装中（请确认 UAC）' : visitorStatus?.ok ? 'IPC 已连接' : '服务未就绪'}</span>
                    {!visitorStatus?.ok && <button className="btn sm primary" onClick={installService} disabled={installing}>{installing ? '安装中...' : '一键安装服务'}</button>}
                    <button className="btn sm" onClick={cleanupRoutes} disabled={switching}>清理残留路由</button>
                  </div>
                </div>
                {vStatus?.running && (
                  <div className="row mono muted" style={{ marginTop: 8 }}>
                    <span className={`status-pill ${vStatus.connected ? 'ok' : 'warn'}`}>{vStatus.connected ? '已连接被控端' : '连接已断开，自动重连中'}</span>
                    <span>当前目标: {selectedTarget?.name || '—'}</span>
                    <span>模式: {vStatus.mode}</span>
                    <span>服务端: {vStatus.server}</span>
                    <span>已下发网段: {vStatus.route_count}</span>
                    <span>TUN: {vStatus.tun || '—'}</span>
                  </div>
                )}
                {visitorStatus && !visitorStatus.ok && !installing && <div className="alert err" style={{ marginBottom: 0, marginTop: 8 }}>{visitorStatus.message}</div>}
              </div>

              <Section title={`代理参数（高级）`} hint="WinTUN 适配器与分流路由仅接管被控端声明的目标网段，默认网关不变；断线 fail-closed 防止流量泄漏到本地网卡。本地监听映射仅在 local_listen 模式下生效。" right={<button className="btn sm" onClick={saveVisitor}>保存参数</button>}>
                <div className="grid-3">
                  <div className="field compact"><label>模式</label>
                    <select value={visitor.mode} onChange={(e) => updateVisitor({ mode: e.target.value })}>
                      <option value="host_proxy">host_proxy（主机流量代理）</option>
                      <option value="local_listen">local_listen（本地端口监听）</option>
                    </select>
                  </div>
                  <div className="field compact"><label>WinTUN 适配器名</label>
                    <input value={visitor.tun_name} onChange={(e) => updateVisitor({ tun_name: e.target.value })} placeholder="TunnelFly TUN" />
                  </div>
                  <div className="field compact"><label>虚拟地址</label>
                    <input className="mono" value={visitor.virtual_ip} onChange={(e) => updateVisitor({ virtual_ip: e.target.value })} />
                  </div>
                  <div className="field compact"><label>MTU</label>
                    <input type="number" value={visitor.mtu} onChange={(e) => updateVisitor({ mtu: Number(e.target.value) })} />
                  </div>
                  <div className="field compact"><label>本地网段冲突策略</label>
                    <select value={visitor.conflict_policy} onChange={(e) => updateVisitor({ conflict_policy: e.target.value })}>
                      <option value="reject">reject（拒绝并告警）</option><option value="warn">warn（仅告警）</option>
                    </select>
                  </div>
                  <div className="field compact"><label>限速（并发流 / 每秒新建）</label>
                    <div className="row">
                      <input type="number" value={visitor.max_streams} onChange={(e) => updateVisitor({ max_streams: Number(e.target.value) })} title="最大并发流" style={{ flex: 1, minWidth: 60 }} />
                      <input type="number" value={visitor.new_streams_per_sec} onChange={(e) => updateVisitor({ new_streams_per_sec: Number(e.target.value) })} title="每秒新建流" style={{ flex: 1, minWidth: 60 }} />
                    </div>
                  </div>
                </div>
                <label style={{ display: 'block', marginTop: 8 }}><input type="checkbox" checked={visitor.fail_closed}
                  onChange={(e) => updateVisitor({ fail_closed: e.target.checked })} /> 断线 fail-closed（不将流量泄漏到本地网卡）</label>
                {visitor.mode === 'local_listen' && (
                  <div style={{ marginTop: 12 }}>
                    <div className="card-head">
                      <div className="section-title"><h3>本地监听映射</h3><Hint text="将本机监听端口转发到被控端内网的目标 IP:port，适用于只访问单个服务的场景。" /></div>
                      <button className="btn sm" onClick={() => updateVisitor({
                        local_listeners: [...(visitor.local_listeners || []), { listen: '127.0.0.1:8080', target: '192.168.1.20:80' }] as never,
                      })}>+ 添加</button>
                    </div>
                    <div className="table-wrap"><table>
                      <thead><tr><th>本地监听</th><th>目标地址</th><th>操作</th></tr></thead>
                      <tbody>
                        {(visitor.local_listeners || []).map((r, i) => (
                          <tr key={i}>
                            <td><input className="mono" value={r.listen} onChange={(e) => setListenerRow(i, { listen: e.target.value })} /></td>
                            <td><input className="mono" value={r.target} onChange={(e) => setListenerRow(i, { target: e.target.value })} /></td>
                            <td><button className="btn sm danger" onClick={() => updateVisitor({
                              local_listeners: (visitor.local_listeners || []).filter((_, j) => j !== i) as never,
                            })}>删除</button></td>
                          </tr>
                        ))}
                      </tbody>
                    </table></div>
                  </div>
                )}
              </Section>

              <Section title={`服务端下发的有效网段（${vRoutes.length}）`} hint="来自目标被控端上报的可访问网段；未收到说明目标被控端尚未上线或未声明网段。">
                {vRoutes.length === 0 ? <div className="muted">尚未收到网段推送；请确认目标被控端已上线并声明网段。</div> : (
                  <div className="table-wrap"><table>
                    <thead><tr><th>RouteID</th><th>名称</th><th>CIDR</th><th>端口策略</th><th>端口</th><th>状态</th></tr></thead>
                    <tbody>
                      {vRoutes.map((r) => (
                        <tr key={r.route_id}>
                          <td className="mono">{r.route_id}</td>
                          <td>{r.name}</td>
                          <td className="mono">{r.cidr}</td>
                          <td className="mono">{r.port_policy}</td>
                          <td className="mono">{r.ports || '—'}</td>
                          <td><span className={`status-pill ${r.enabled ? 'ok' : ''}`}>{r.enabled ? '启用' : '停用'}</span></td>
                        </tr>
                      ))}
                    </tbody>
                  </table></div>
                )}
              </Section>

              <Section title="特权服务安装命令" hint="首次使用需以管理员权限安装特权服务；也可点击上方「一键安装服务」。安装后 GUI 运行期间无需 UAC 弹窗。">
                <div className="row">
                  <input className="mono" readOnly value={installCmd} onFocus={(e) => e.target.select()} />
                  <button className="btn sm" onClick={() => { navigator.clipboard?.writeText(installCmd); notify('安装命令已复制') }}>复制</button>
                </div>
              </Section>
            </>
          )}

          {tab === 'logs' && (
            <div className="card fill">
              <div className="card-head">
                <div className="section-title"><h3>实时日志</h3><Hint text="汇总 System / Agent / Visitor 的连接、断开、自动重连、握手、网段注册与异常事件，最近保留 600 条。" /></div>
                <div className="row">
                  <input value={logFilter} onChange={(e) => setLogFilter(e.target.value)} placeholder="过滤关键词" style={{ width: 160 }} />
                  <label><input type="checkbox" checked={autoScroll} onChange={(e) => setAutoScroll(e.target.checked)} /> 自动滚动</label>
                  <button className="btn sm" onClick={() => setLogs([])}>清空</button>
                </div>
              </div>
              <div className="logbox">
                {visibleLogs.length === 0 ? '等待隧道事件...' : visibleLogs.join('\n')}
                <div ref={logEnd} />
              </div>
            </div>
          )}
        </main>
      </div>
      {(toast || errorMsg) && (
        <div className="toast-stack">
          {toast && <div className="toast">{toast}</div>}
          {errorMsg && (
            <div className="toast err" role="alert">
              <span>{errorMsg}</span>
              <button className="toast-close" onClick={() => setErrorMsg(null)} title="关闭错误提示">×</button>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
