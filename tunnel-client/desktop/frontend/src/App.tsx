import { useCallback, useEffect, useRef, useState } from 'react'
import { Events } from '@wailsio/runtime'
import {
  AgentService, ControlledEnd, ServiceResult, SystemService, UpdateService,
  VisitorConfig, VisitorService, VisitorTarget, VisitorTargets,
} from '../bindings/tunnel-fly-desktop'
import './styles.css'

type Tab = 'system' | 'agent' | 'visitor' | 'logs'

interface RouteRow {
  route_id?: number; name: string; cidr: string; port_policy: string
  ports?: string; enabled: boolean
}
interface ListenerRow { listen: string; target: string }
interface EndRow { name: string; token: string; routes: RouteRow[] }
interface AgentStatus { running: boolean; client_id: number; detail: string }
interface SysStatus { logged_in: boolean; username: string; role: string }
interface TargetRow { id: string; name: string; token: string }

const emptySysStatus: SysStatus = { logged_in: false, username: '', role: '' }
const emptyAgentStatus: AgentStatus = { running: false, client_id: 0, detail: '未运行' }
const newId = () => (typeof crypto !== 'undefined' && crypto.randomUUID)
  ? crypto.randomUUID()
  : `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`

export default function App() {
  const [tab, setTab] = useState<Tab>('system')
  const [sys, setSys] = useState({ server_address: 'wss://127.0.0.1:8443', username: '', remember: false })
  const [sysStatus, setSysStatus] = useState<SysStatus>(emptySysStatus)
  const [loginUser, setLoginUser] = useState('')
  const [loginPass, setLoginPass] = useState('')

  const [end, setEnd] = useState<EndRow>({ name: '', token: '', routes: [] })
  const [agentStatus, setAgentStatus] = useState<AgentStatus>(emptyAgentStatus)

  const [visitor, setVisitor] = useState<VisitorConfig>(new VisitorConfig())
  const [targets, setTargets] = useState<VisitorTargets>(new VisitorTargets())
  const [visitorStatus, setVisitorStatus] = useState<ServiceResult | null>(null)
  const [installCmd, setInstallCmd] = useState('')

  const [appVersion, setAppVersion] = useState('')
  const [logs, setLogs] = useState<string[]>([])
  const [toast, setToast] = useState<{ msg: string; err: boolean } | null>(null)
  const logEnd = useRef<HTMLDivElement | null>(null)

  const notify = useCallback((msg: string, err = false) => setToast({ msg, err }), [])
  useEffect(() => {
    if (!toast) return
    const t = setTimeout(() => setToast(null), 4500)
    return () => clearTimeout(t)
  }, [toast])

  const run = async (fn: () => Promise<unknown>, okMsg?: string) => {
    try {
      const res = await fn()
      if (okMsg) notify(okMsg)
      return res
    } catch (e) {
      notify(String(e), true)
      return null
    }
  }

  useEffect(() => {
    SystemService.Load().then((s) => {
      setSys({ ...s })
      setLoginUser(s.username || '')
    }).catch((e) => notify(String(e), true))
    SystemService.Status().then((s) => setSysStatus({ ...s })).catch(() => {})
    SystemService.GetEnd().then((e) => setEnd({ ...e, routes: (e.routes || []) as unknown as RouteRow[] })).catch(() => {})
    SystemService.GetVisitor().then((v) => setVisitor(new VisitorConfig(v))).catch(() => {})
    SystemService.GetVisitorTargets().then((vt) => setTargets(new VisitorTargets(vt))).catch(() => {})
    VisitorService.InstallCommand().then(setInstallCmd).catch(() => {})
    UpdateService.Version().then(setAppVersion).catch(() => {})

    Events.On('log', (ev: unknown) => {
      const data = (ev as { data?: unknown })?.data
      setLogs((prev) => [...prev.slice(-600), `${new Date().toLocaleTimeString()} ${String(data ?? '')}`])
    })
    Events.On('system-status', (ev: unknown) => {
      const data = (ev as { data?: unknown })?.data
      if (data) setSysStatus({ ...(data as SysStatus) })
    })

    const poll = () => {
      AgentService.Status().then((s) => setAgentStatus({ ...s })).catch(() => {})
      VisitorService.GetStatus()
        .then((r) => setVisitorStatus(new ServiceResult(r)))
        .catch((e) => setVisitorStatus(new ServiceResult({ ok: false, message: String(e) })))
    }
    poll()
    const timer = setInterval(poll, 3000)
    return () => clearInterval(timer)
  }, [notify])

  useEffect(() => { logEnd.current?.scrollIntoView() }, [logs])

  const updateSys = (patch: Partial<typeof sys>) => setSys((s) => ({ ...s, ...patch }))
  const updateEnd = (patch: Partial<EndRow>) => setEnd((e) => ({ ...e, ...patch }))
  const saveSystem = () => run(() => SystemService.Save({ ...sys } as never), '系统配置已保存')
  const login = async () => {
    const saved = await run(() => SystemService.Save({ ...sys, username: loginUser } as never))
    if (saved === null) return
    const res = await run(() => SystemService.Login(loginUser, loginPass))
    if (res) {
      const r = res as { ok: boolean; message: string }
      notify(r.message || (r.ok ? '登录成功' : '登录失败'), !r.ok)
      if (r.ok) setLoginPass('')
    }
  }
  const logout = () => run(() => SystemService.Logout(), '已退出登录并停止被控端')

  const saveEnd = () => run(() => SystemService.SaveEnd(end as unknown as ControlledEnd), '被控端配置已保存（token 经 DPAPI 加密）')
  const startAgent = async () => {
    const saved = await run(() => SystemService.SaveEnd(end as unknown as ControlledEnd))
    if (saved === null) return
    await run(() => AgentService.Start(end as unknown as ControlledEnd), '被控端已启动')
    const st = await AgentService.Status()
    setAgentStatus({ ...st })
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
    const nextTargets = targetRows.filter((t) => t.id !== id)
    const next = new VisitorTargets({
      targets: nextTargets as never,
      selected: targets.selected === id ? (nextTargets[0]?.id || '') : targets.selected,
    })
    setTargets(next)
    await saveTargets(next, '已删除访问端被控端')
  }
  const connectTarget = async (id: string) => {
    if (visitorStatus?.status?.running && targets.selected !== id) {
      await run(() => VisitorService.Stop())
    }
    const next = new VisitorTargets({ ...targets, selected: id })
    setTargets(next)
    const saved = await saveTargets(next)
    if (saved === null) return
    const res = await run(() => VisitorService.StartTarget(id))
    if (res) {
      const r = res as ServiceResult
      setVisitorStatus(r)
      notify(r.message || '访问端已启动', !r.ok)
    }
  }

  const updateVisitor = (patch: Partial<VisitorConfig>) => setVisitor((v) => new VisitorConfig({ ...v, ...patch }))
  const saveVisitor = () => run(() => SystemService.SaveVisitor(new VisitorConfig(visitor)), '访问端参数已保存')
  const setListenerRow = (i: number, patch: Partial<ListenerRow>) =>
    setVisitor((v) => new VisitorConfig({
      ...v,
      local_listeners: (v.local_listeners || []).map((r, j) => j === i ? { ...r, ...patch } : r) as never,
    }))
  const stopVisitor = async () => {
    const res = await run(() => VisitorService.Stop())
    if (res) { setVisitorStatus(res as ServiceResult); notify((res as ServiceResult).message) }
  }
  const cleanupRoutes = async () => {
    const res = await run(() => VisitorService.CleanupRoutes())
    if (res) { setVisitorStatus(res as ServiceResult); notify((res as ServiceResult).message, !(res as ServiceResult).ok) }
  }

  const vStatus = visitorStatus?.status
  const vRoutes = visitorStatus?.routes || []
  const selectedTarget = targetRows.find((t) => t.id === targets.selected)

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
          <div>关闭窗口最小化到托盘，后台隧道继续运行。</div>
          <div style={{ marginTop: 6 }}>GUI 无需管理员权限</div>
          <div className="row" style={{ marginTop: 10 }}>
            <button className="btn sm" onClick={() => run(() => UpdateService.Check(), '已发起更新检查，请在更新窗口查看结果')}>检查更新</button>
            <span>{appVersion || 'dev'}</span>
          </div>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <h2>{{ system: '系统配置 / 用户登录', agent: '被控端 Agent', visitor: '访问端 Visitor', logs: '实时日志' }[tab]}</h2>
          <div className="row">
            <span className={`badge ${sysStatus.logged_in ? 'ok' : 'off'}`}>
              {sysStatus.logged_in ? `已登录 ${sysStatus.username}${sysStatus.role ? ` (${sysStatus.role})` : ''}` : '未登录'}
            </span>
            <span className={`badge ${agentStatus.running ? 'ok' : 'off'}`}>Agent {agentStatus.running ? '运行中' : '未运行'}</span>
            <span className={`badge ${vStatus?.running ? 'ok' : 'off'}`}>Visitor {vStatus?.running ? '运行中' : '未运行'}</span>
          </div>
        </header>

        <main className="content">
          {tab === 'system' && (
            <>
              <div className="card">
                <div className="card-head"><h3>系统服务端配置</h3><button className="btn primary" onClick={saveSystem}>保存系统配置</button></div>
                <div className="field"><label>服务端地址（wss://，全局生效）</label>
                  <input value={sys.server_address} onChange={(e) => updateSys({ server_address: e.target.value })} placeholder="wss://server.example.com:8443" />
                </div>
                <div className="row">
                  <label><input type="checkbox" checked={sys.remember}
                    onChange={(e) => updateSys({ remember: e.target.checked })} /> 记住登录凭据（Windows DPAPI 加密）</label>
                  <span className="muted">TLS 证书在编译时生成并内嵌于客户端，无需配置。</span>
                </div>
              </div>

              <div className="card">
                <div className="card-head"><h3>用户登录</h3>
                  {sysStatus.logged_in && <button className="btn danger" onClick={logout}>退出登录</button>}
                </div>
                <p className="muted" style={{ marginTop: 0 }}>登录是用户行为，与被控端 token 无关。一个客户端只运行一个被控端 Agent，与访问端共用上方系统服务端地址与当前登录用户。</p>
                <div className="grid-2">
                  <div className="field"><label>用户名</label>
                    <input value={loginUser} onChange={(e) => setLoginUser(e.target.value)} placeholder="admin" />
                  </div>
                  <div className="field"><label>密码</label>
                    <input type="password" value={loginPass} onChange={(e) => setLoginPass(e.target.value)} placeholder="输入密码" />
                  </div>
                </div>
                <div className="row">
                  <button className="btn primary" onClick={login}>登录</button>
                  <span className={`badge ${sysStatus.logged_in ? 'ok' : 'off'}`}>{sysStatus.logged_in ? '会话有效' : '未登录'}</span>
                </div>
              </div>

              <div className="alert info">
                一个客户端对应一个被控端 Agent：设置服务端地址、用户名和密码完成登录，再在「被控端 Agent」页填写该客户端的 token 即可运行；可访问网段由被控端上报到服务端，服务端再按 token 下发到访问端。本期不支持 FTP，文件传输请使用 SFTP。
              </div>
            </>
          )}

          {tab === 'agent' && (
            <>
              {!sysStatus.logged_in && <div className="alert err">尚未登录用户账号：请先在下方填写服务端地址、用户名和密码并登录，再启动被控端。</div>}
              <div className="card">
                <div className="card-head">
                  <h3>运行前提：服务端地址与用户登录</h3>
                  <div className="row">
                    <span className={`badge ${sysStatus.logged_in ? 'ok' : 'err'}`}>{sysStatus.logged_in ? '已登录' : '未登录'}</span>
                    {sysStatus.logged_in && <button className="btn sm danger" onClick={logout}>退出登录</button>}
                  </div>
                </div>
                <div className="grid-3">
                  <div className="field"><label>服务端地址（wss://）</label>
                    <input value={sys.server_address} onChange={(e) => updateSys({ server_address: e.target.value })} />
                  </div>
                  <div className="field"><label>用户名</label>
                    <input value={loginUser} onChange={(e) => setLoginUser(e.target.value)} placeholder="admin" />
                  </div>
                  <div className="field"><label>密码</label>
                    <input type="password" value={loginPass} onChange={(e) => setLoginPass(e.target.value)} placeholder="输入密码" />
                  </div>
                </div>
                <div className="row">
                  <button className="btn primary" onClick={login}>保存并登录</button>
                  <span className="muted">系统级配置，与下面的被控端 token 共同决定本客户端的隧道连接。</span>
                </div>
              </div>

              <div className="card">
                <div className="card-head">
                  <h3>被控端 Agent（本客户端唯一）</h3>
                  <div className="row">
                    <span className={`badge ${agentStatus.running ? 'ok' : 'off'}`}>{agentStatus.detail || '未运行'}</span>
                    {agentStatus.client_id ? <span className="mono">ClientID #{agentStatus.client_id}</span> : null}
                    {agentStatus.running
                      ? <button className="btn danger" onClick={stopAgent}>停止</button>
                      : <button className="btn primary" onClick={startAgent}>保存并启动</button>}
                  </div>
                </div>
                <div className="grid-2">
                  <div className="field"><label>客户端名称（可选）</label>
                    <input value={end.name} onChange={(e) => updateEnd({ name: e.target.value })} placeholder="默认 windows-desktop" />
                  </div>
                  <div className="field"><label>被控端 Token</label>
                    <input className="mono" type="password" value={end.token} onChange={(e) => updateEnd({ token: e.target.value })} placeholder="服务端为该客户端签发的 token" />
                  </div>
                </div>
                <div className="row">
                  <button className="btn sm" onClick={saveEnd}>仅保存配置</button>
                  <span className="muted">token 经 Windows DPAPI 加密保存；修改网段后请重启被控端以重新上报。</span>
                </div>
              </div>

              <div className="card">
                <div className="card-head">
                  <h3>可访问网段（上报到服务端，由服务端下发到访问端）</h3>
                  <button className="btn sm" onClick={() => updateEnd({
                    routes: [...(end.routes || []), { name: '', cidr: '192.168.1.0/24', port_policy: 'all', ports: '', enabled: true }],
                  })}>+ 添加网段</button>
                </div>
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
                {(end.routes || []).length === 0 && <div className="muted" style={{ padding: 12 }}>尚未声明网段（禁止 0.0.0.0/0，前缀长度需 ≥ 8）</div>}
              </div>
            </>
          )}

          {tab === 'visitor' && (
            <>
              {!sysStatus.logged_in && <div className="alert err">尚未登录用户账号：请先在「系统配置 / 登录」页完成登录，再启动访问端代理。</div>}
              <div className="alert info">
                访问端主机流量代理由 LocalSystem 特权服务 <span className="mono">TunnelFlyVisitor</span> 创建 WinTUN 适配器与分流路由，GUI 通过受 ACL 保护的命名管道控制它。仅目标网段流量进入隧道，默认网关不变，断线 fail-closed。
              </div>

              <div className="card">
                <div className="card-head">
                  <h3>目标被控端（可添加多个，名称 + token）</h3>
                  <div className="row">
                    <button className="btn sm primary" onClick={addTarget}>+ 添加被控端</button>
                    <button className="btn sm" onClick={() => saveTargets(new VisitorTargets(targets), '目标被控端列表已保存（token 经 DPAPI 加密）')}>保存列表</button>
                  </div>
                </div>
                <table>
                  <thead><tr><th>名称</th><th>Token</th><th>连接状态</th><th>操作</th></tr></thead>
                  <tbody>
                    {targetRows.map((t) => {
                      const active = vStatus?.running && targets.selected === t.id
                      return (
                        <tr key={t.id} className={targets.selected === t.id ? 'selected-row' : ''}>
                          <td><input value={t.name} onChange={(e) => patchTarget(t.id, { name: e.target.value })} placeholder="例如：办公室主机" /></td>
                          <td><input className="mono" type="password" value={t.token} onChange={(e) => patchTarget(t.id, { token: e.target.value })} placeholder="目标被控端 token" /></td>
                          <td><span className={`badge ${active ? 'ok' : 'off'}`}>{active ? '当前连接' : '未连接'}</span></td>
                          <td>
                            <div className="row">
                              <button className="btn sm primary" onClick={() => connectTarget(t.id)}>{active ? '重新连接' : '连接'}</button>
                              <button className="btn sm danger" onClick={() => removeTarget(t.id)}>删除</button>
                            </div>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
                {targetRows.length === 0 && <div className="muted" style={{ padding: 12 }}>尚未添加目标被控端，点击「添加被控端」填写名称与 token。</div>}
              </div>

              <div className="card">
                <div className="card-head">
                  <h3>特权服务状态</h3>
                  <div className="row">
                    <span className={`badge ${visitorStatus?.ok ? 'ok' : 'err'}`}>{visitorStatus?.ok ? 'IPC 已连接' : '服务未就绪'}</span>
                    {!visitorStatus?.ok && <button className="btn sm primary" onClick={() => run(() => VisitorService.InstallService(), '已请求管理员权限安装特权服务，请在 UAC 弹窗确认后重试')}>一键安装服务</button>}
                    {visitorStatus && !visitorStatus.ok && <button className="btn sm" onClick={() => notify(visitorStatus.message || '', true)}>查看原因</button>}
                    {vStatus?.running
                      ? <button className="btn danger" onClick={stopVisitor}>停止代理</button>
                      : <button className="btn primary" onClick={() => selectedTarget ? connectTarget(selectedTarget.id) : notify('请先添加目标被控端', true)}>启动代理</button>}
                    <button className="btn sm" onClick={cleanupRoutes}>清理残留路由</button>
                  </div>
                </div>
                {vStatus?.running && (
                  <div className="row mono">
                    <span>当前目标: {selectedTarget?.name || '—'}</span>
                    <span>模式: {vStatus.mode}</span>
                    <span>服务端: {vStatus.server}</span>
                    <span>已下发网段: {vStatus.route_count}</span>
                    <span>TUN: {vStatus.tun || '—'}</span>
                  </div>
                )}
                <div style={{ marginTop: 10 }}>
                  <div className="muted" style={{ marginBottom: 4 }}>首次使用需以管理员权限安装特权服务（也可点击上方「一键安装服务」；GUI 运行期间无需 UAC）：</div>
                  <div className="row">
                    <input className="mono" readOnly value={installCmd} onFocus={(e) => e.target.select()} />
                    <button className="btn sm" onClick={() => { navigator.clipboard?.writeText(installCmd); notify('安装命令已复制') }}>复制</button>
                  </div>
                </div>
              </div>

              <div className="card">
                <div className="card-head"><h3>代理参数</h3><button className="btn sm" onClick={saveVisitor}>保存参数</button></div>
                <div className="grid-3">
                  <div className="field"><label>模式</label>
                    <select value={visitor.mode} onChange={(e) => updateVisitor({ mode: e.target.value })}>
                      <option value="host_proxy">host_proxy（主机流量代理）</option>
                      <option value="local_listen">local_listen（本地端口监听）</option>
                    </select>
                  </div>
                  <div className="field"><label>WinTUN 适配器名</label>
                    <input value={visitor.tun_name} onChange={(e) => updateVisitor({ tun_name: e.target.value })} placeholder="TunnelFly TUN" />
                  </div>
                  <div className="field"><label>虚拟地址</label>
                    <input className="mono" value={visitor.virtual_ip} onChange={(e) => updateVisitor({ virtual_ip: e.target.value })} />
                  </div>
                  <div className="field"><label>MTU</label>
                    <input type="number" value={visitor.mtu} onChange={(e) => updateVisitor({ mtu: Number(e.target.value) })} />
                  </div>
                  <div className="field"><label>本地网段冲突策略</label>
                    <select value={visitor.conflict_policy} onChange={(e) => updateVisitor({ conflict_policy: e.target.value })}>
                      <option value="reject">reject（拒绝并告警）</option>
                      <option value="warn">warn（仅告警）</option>
                    </select>
                  </div>
                  <div className="field"><label>限速（并发流 / 每秒新建）</label>
                    <div className="row">
                      <input type="number" value={visitor.max_streams} onChange={(e) => updateVisitor({ max_streams: Number(e.target.value) })} title="最大并发流" />
                      <input type="number" value={visitor.new_streams_per_sec} onChange={(e) => updateVisitor({ new_streams_per_sec: Number(e.target.value) })} title="每秒新建流" />
                    </div>
                  </div>
                </div>
                <label><input type="checkbox" checked={visitor.fail_closed}
                  onChange={(e) => updateVisitor({ fail_closed: e.target.checked })} /> 断线 fail-closed（不将流量泄漏到本地网卡）</label>
              </div>

              {visitor.mode === 'local_listen' && (
                <div className="card">
                  <div className="card-head">
                    <h3>本地监听映射</h3>
                    <button className="btn sm" onClick={() => updateVisitor({
                      local_listeners: [...(visitor.local_listeners || []), { listen: '127.0.0.1:8080', target: '192.168.1.20:80' }] as never,
                    })}>+ 添加</button>
                  </div>
                  <table>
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
                  </table>
                </div>
              )}

              <div className="card">
                <div className="card-head"><h3>服务端下发的有效网段（{vRoutes.length}）</h3></div>
                {vRoutes.length === 0 ? <div className="muted">尚未收到网段推送；请确认目标被控端已上线并声明网段。</div> : (
                  <table>
                    <thead><tr><th>RouteID</th><th>名称</th><th>CIDR</th><th>端口策略</th><th>端口</th><th>状态</th></tr></thead>
                    <tbody>
                      {vRoutes.map((r) => (
                        <tr key={r.route_id}>
                          <td className="mono">{r.route_id}</td>
                          <td>{r.name}</td>
                          <td className="mono">{r.cidr}</td>
                          <td className="mono">{r.port_policy}</td>
                          <td className="mono">{r.ports || '—'}</td>
                          <td><span className={`badge ${r.enabled ? 'ok' : 'off'}`}>{r.enabled ? '启用' : '停用'}</span></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </>
          )}

          {tab === 'logs' && (
            <div className="card">
              <div className="card-head">
                <h3>实时日志</h3>
                <button className="btn sm" onClick={() => setLogs([])}>清空</button>
              </div>
              <div className="logbox">
                {logs.length === 0 ? '等待隧道事件...' : logs.join('\n')}
                <div ref={logEnd} />
              </div>
            </div>
          )}
        </main>
      </div>
      {toast && <div className={`toast ${toast.err ? 'err' : ''}`}>{toast.msg}</div>}
    </div>
  )
}
