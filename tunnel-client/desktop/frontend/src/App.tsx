import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { Events } from '@wailsio/runtime'
import {
  AgentService, ControlledEnd, FileTransferService, ServiceResult, SystemService, UpdateService,
  VisitorConfig, VisitorService, VisitorTarget, VisitorTargets,
} from '../bindings/tunnel-client/desktop'
import './styles.css'

type Tab = 'system' | 'agent' | 'visitor' | 'transfer' | 'logs'

interface RouteRow {
  route_id?: number; name: string; cidr: string; port_policy: string
  ports?: string; enabled: boolean
}
interface ListenerRow { listen: string; target: string }
interface EndRow { name: string; host_id: string; token: string; receive_dir: string; routes: RouteRow[] }
interface AgentStatus { running: boolean; client_id: number; host_id?: string; token?: string; receive_dir?: string; detail: string; error?: string }
interface SysStatus { logged_in: boolean; configured: boolean; username: string; role: string; error?: string }
interface TargetRow { id: string; name: string; host_id: string; token: string }
interface PickedFile { path: string; name: string; size: number }
interface TransferRow {
  id: string; file_name: string; file_size: number; bytes_sent: number
  state: 'running' | 'completed' | 'failed' | 'cancelled' | string
  message?: string; saved_path?: string; sha256?: string; transport?: string
  started_at_ms?: number; finished_at_ms?: number
}
type VisitorResult = Omit<ServiceResult, 'transfer'> & { logs?: string[]; transfer?: TransferRow }
interface ServiceStatus {
  running: boolean; connected?: boolean; target_id?: string
  mode?: string; server?: string; route_count?: number; local_addrs?: string[]; tun?: string
}

const emptySysStatus: SysStatus = { logged_in: false, configured: false, username: '', role: '' }
const emptyAgentStatus: AgentStatus = { running: false, client_id: 0, host_id: '', token: '', detail: '未运行' }
const newId = () => (typeof crypto !== 'undefined' && crypto.randomUUID)
  ? crypto.randomUUID()
  : `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`

const formatBytes = (n: number) => {
  if (!Number.isFinite(n) || n <= 0) return '0 B'
  if (n < 1024) return `${n} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let v = n
  let i = -1
  do { v /= 1024; i++ } while (v >= 1024 && i < units.length - 1)
  return `${v.toFixed(v >= 100 ? 0 : v >= 10 ? 1 : 2)} ${units[i]}`
}
const transferStateLabel = (state?: string) => ({
  running: '传输中', completed: '传输成功', failed: '传输失败', cancelled: '已取消',
} as Record<string, string>)[state || ''] || '未开始'

// Eye icons used by the visitor pairing-token field to reveal plaintext.
function EyeIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7-11-7-11-7z" />
      <circle cx="12" cy="12" r="3" />
    </svg>
  )
}
function EyeOffIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M17.94 17.94A10.94 10.94 0 0 1 12 19c-7 0-11-7-11-7a21.8 21.8 0 0 1 5.06-5.94" />
      <path d="M9.9 4.24A10.94 10.94 0 0 1 12 5c7 0 11 7 11 7a21.8 21.8 0 0 1-3.17 4.19" />
      <path d="M14.12 14.12a3 3 0 1 1-4.24-4.24" />
      <line x1="1" y1="1" x2="23" y2="23" />
    </svg>
  )
}

// Document icon used by the file-transfer page.
function FileIcon({ size = 20 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
      <path d="M14 2v6h6" />
    </svg>
  )
}

// Two-step onboarding indicator shown before the user is logged in.
function SetupSteps({ current }: { current: 0 | 1 }) {
  const steps = ['配置服务端地址', '用户登录']
  return (
    <div className="steps">
      {steps.map((label, i) => (
        <div key={label} className={`step ${i === current ? 'active' : i < current ? 'done' : ''}`}>
          <span className="step-index">{i < current ? '✓' : i + 1}</span>
          <span className="step-label">{label}</span>
          {i < steps.length - 1 && <span className="step-line" />}
        </div>
      ))}
    </div>
  )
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
  const [sys, setSys] = useState({ server_address: '', username: '', password: '', remember: true })
  const [sysStatus, setSysStatus] = useState<SysStatus>(emptySysStatus)
  const [loginUser, setLoginUser] = useState('')
  const [loginPass, setLoginPass] = useState('')
  const [booted, setBooted] = useState(false)
  const [addrDraft, setAddrDraft] = useState('')
  const [editingAddr, setEditingAddr] = useState(false)
  const [savingAddr, setSavingAddr] = useState(false)
  const [loggingIn, setLoggingIn] = useState(false)

  const [end, setEnd] = useState<EndRow>({ name: '', host_id: '', token: '', receive_dir: '', routes: [] })
  const [agentStatus, setAgentStatus] = useState<AgentStatus>(emptyAgentStatus)

  const [pickedFile, setPickedFile] = useState<PickedFile | null>(null)
  const [transfer, setTransfer] = useState<TransferRow | null>(null)
  const [transferBusy, setTransferBusy] = useState(false)
  const [cancellingTransfer, setCancellingTransfer] = useState(false)

  const [visitor, setVisitor] = useState<VisitorConfig>(new VisitorConfig())
  const [targets, setTargets] = useState<VisitorTargets>(new VisitorTargets())
  // Visitor targets are shown read-only by default; only the row being
  // edited switches to inputs (draft is discarded on cancel).
  const [editingTargetId, setEditingTargetId] = useState<string | null>(null)
  const [targetDraft, setTargetDraft] = useState<TargetRow | null>(null)
  const [newTargetId, setNewTargetId] = useState<string | null>(null)
  const [revealedDraftToken, setRevealedDraftToken] = useState(false)
  const [savingTarget, setSavingTarget] = useState(false)
  const [visitorStatus, setVisitorStatus] = useState<VisitorResult | null>(null)
  const [installCmd, setInstallCmd] = useState('')
  const [installing, setInstalling] = useState(false)
  const [stoppingService, setStoppingService] = useState(false)
  const [serviceStopped, setServiceStopped] = useState(false)
  const [switching, setSwitching] = useState(false)

  const [appVersion, setAppVersion] = useState('')
  const [logs, setLogs] = useState<string[]>([])
  const [logFilter, setLogFilter] = useState('')
  const [autoScroll, setAutoScroll] = useState(true)
  const [toast, setToast] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const logBoxRef = useRef<HTMLDivElement | null>(null)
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
    SystemService.Load().then(async (s) => {
      setSys({ ...s })
      setLoginUser(s.username || '')
      setLoginPass(s.password || '')
      // Read the remaining persisted state only after Load() has populated the
      // Go-side SystemService; issuing these calls in parallel with Load() can
      // return empty values and hide saved visitor targets in the UI.
      await Promise.all([
        SystemService.Status().then((st) => setSysStatus({ ...st })).catch(() => {}),
        SystemService.GetEnd().then((e) => setEnd({ ...e, routes: (e.routes || []) as unknown as RouteRow[] })).catch(() => {}),
        SystemService.GetVisitor().then((v) => setVisitor(new VisitorConfig(v))).catch(() => {}),
        SystemService.GetVisitorTargets().then((vt) => setTargets(new VisitorTargets(vt))).catch(() => {}),
      ])
      if (s.server_address && s.username && s.password) {
        SystemService.Login(s.username, s.password).then((r) => {
          if (!r.ok) notify(r.message || '自动登录失败', true)
        }).catch(() => {})
      }
      setBooted(true)
    }).catch((e) => { notify(String(e), true); setBooted(true) })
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
          if (res.ok) setServiceStopped(false)
          setVisitorStatus(res)
        })
        .catch((e) => setVisitorStatus(new ServiceResult({ ok: false, message: String(e) })))
    }
    poll()
    const timer = setInterval(poll, 3000)
    return () => clearInterval(timer)
  }, [notify, pushLogLines])

  // When the live-log tab is opened, always jump to the newest line (even if
  // the user previously turned 自动滚动 off); subsequent live updates follow
  // the 自动滚动 toggle.
  useEffect(() => {
    if (tab !== 'logs') return
    const el = logBoxRef.current
    if (!el) return
    el.scrollTop = el.scrollHeight
    const raf = requestAnimationFrame(() => { el.scrollTop = el.scrollHeight })
    return () => cancelAnimationFrame(raf)
  }, [tab])

  useEffect(() => {
    if (tab !== 'logs' || !autoScroll) return
    const el = logBoxRef.current
    if (el) el.scrollTop = el.scrollHeight
  }, [tab, logs, autoScroll, logFilter])

  // Poll the active file transfer every 300ms until it reaches a terminal state.
  useEffect(() => {
    if (!transfer || transfer.state !== 'running') return
    const id = transfer.id
    let stopped = false
    const tick = () => {
      FileTransferService.Status(id).then((raw) => {
        if (stopped) return
        const r = raw as unknown as VisitorResult
        pushLogLines(r.logs)
        if (!r.ok) {
          const msg = r.message || '获取文件传输状态失败'
          setTransfer((prev) => prev && prev.id === id ? { ...prev, state: 'failed', message: msg } : prev)
          notify(msg, true)
          return
        }
        if (!r.transfer) return
        const next = { ...r.transfer }
        setTransfer(next)
        if (next.state === 'completed') {
          const via = next.transport === 'p2p' ? 'P2P 直连' : '服务器中转'
          notify(`文件已传输到被控端（${via}）：${next.saved_path || next.file_name}`)
        } else if (next.state === 'failed') {
          notify(next.message || '文件传输失败', true)
        } else if (next.state === 'cancelled') {
          notify('已取消文件传输')
        }
      }).catch((e) => {
        if (stopped) return
        const msg = `无法获取文件传输状态: ${String(e)}`
        setTransfer((prev) => prev && prev.id === id ? { ...prev, state: 'failed', message: msg } : prev)
        notify(msg, true)
      })
    }
    tick()
    const timer = setInterval(tick, 300)
    return () => { stopped = true; clearInterval(timer) }
  }, [transfer?.id, transfer?.state, notify, pushLogLines])

  // Also clear a sticky error when the privileged service IPC recovers on its own.
  useEffect(() => {
    const ok = visitorStatus?.ok
    if (prevVisitorOk.current === false && ok === true) setErrorMsg(null)
    prevVisitorOk.current = ok ?? null
  }, [visitorStatus?.ok])

  const updateEnd = (patch: Partial<EndRow>) => setEnd((e) => ({ ...e, ...patch }))

  const refreshSysStatus = async () => {
    try {
      const st = await SystemService.Status()
      setSysStatus({ ...emptySysStatus, ...st })
      return st
    } catch {
      return null
    }
  }

  // Persist a new server address (first-time setup or change from settings).
  // Changing the address invalidates the runtime session, so the page falls
  // back to the login step afterwards.
  const saveServerAddress = async (raw: string, okMsg: string) => {
    const addr = raw.trim()
    if (!addr) { notify('请先填写服务端地址', true); return false }
    if (!/^(wss|https):\/\//i.test(addr)) {
      notify('服务端地址需以 wss:// 开头，例如 wss://server.example.com:8443', true)
      return false
    }
    setSavingAddr(true)
    try {
      const saved = await run(() => SystemService.Save({
        server_address: addr, username: loginUser.trim(), password: loginPass, remember: true,
      } as never))
      if (saved === null) return false
      setSys((s) => ({ ...s, server_address: addr }))
      await refreshSysStatus()
      notify(okMsg)
      return true
    } finally {
      setSavingAddr(false)
    }
  }

  const login = async () => {
    if (!loginUser.trim()) { notify('请输入用户名', true); return }
    if (!loginPass) { notify('请输入密码', true); return }
    setLoggingIn(true)
    try {
      const res = await run(() => SystemService.Login(loginUser.trim(), loginPass))
      if (res) {
        const r = res as { ok: boolean; message: string }
        await refreshSysStatus()
        if (r.ok) {
          setSys((s) => ({ ...s, username: loginUser.trim(), password: loginPass }))
          notify(`登录成功，欢迎 ${loginUser.trim()}`)
        } else {
          notify(r.message || '登录失败', true)
        }
      }
    } finally {
      setLoggingIn(false)
    }
  }
  const logout = async () => {
    const res = await run(() => SystemService.Logout(), '已退出登录')
    if (res === null) return
    setLoginPass('')
    setSys((s) => ({ ...s, password: '' }))
    setEditingAddr(false)
    await refreshSysStatus()
  }

  const saveEnd = () => run(() => SystemService.SaveEnd(end as unknown as ControlledEnd), '被控端配置已保存')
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
  const patchDraft = (patch: Partial<TargetRow>) =>
    setTargetDraft((d) => (d ? { ...d, ...patch } : d))
  const startEditTarget = (t: TargetRow) => {
    if (switching || savingTarget) return
    setEditingTargetId(t.id)
    setTargetDraft({ id: t.id, name: t.name || '', host_id: t.host_id || '', token: t.token || '' })
    setNewTargetId(null)
    setRevealedDraftToken(false)
  }
  const addTarget = () => {
    if (switching || savingTarget) return
    if (editingTargetId) {
      notify('请先保存或取消当前正在编辑的被控端', true)
      return
    }
    const t = new VisitorTarget({ id: newId(), name: '', host_id: '', token: '' })
    setTargets((prev) => new VisitorTargets({
      ...prev,
      targets: [...(prev.targets || []), t] as never,
    }))
    setEditingTargetId(t.id)
    setTargetDraft({ id: t.id, name: '', host_id: '', token: '' })
    setNewTargetId(t.id)
    setRevealedDraftToken(false)
  }
  const cancelEditTarget = () => {
    if (newTargetId && editingTargetId === newTargetId) {
      setTargets((prev) => new VisitorTargets({
        ...prev,
        targets: (prev.targets || []).filter((x) => x.id !== newTargetId) as never,
      }))
    }
    setEditingTargetId(null)
    setTargetDraft(null)
    setNewTargetId(null)
    setRevealedDraftToken(false)
  }
  const saveEditTarget = async () => {
    if (!targetDraft || savingTarget) return
    const hostID = targetDraft.host_id.trim()
    const token = targetDraft.token.trim()
    if (!hostID || !token) {
      notify('请填写主机ID 与配对 Token', true)
      return
    }
    const saved: TargetRow = {
      id: targetDraft.id,
      name: targetDraft.name.trim(),
      host_id: hostID,
      token,
    }
    const isNew = editingTargetId === newTargetId
    const next = new VisitorTargets({
      targets: targetRows.map((t) => (t.id === saved.id ? saved : t)) as never,
      selected: targets.selected || (isNew ? saved.id : ''),
    })
    setSavingTarget(true)
    try {
      const res = await saveTargets(next, '目标被控端已保存')
      if (res === null) return
      setTargets(next)
      setEditingTargetId(null)
      setTargetDraft(null)
      setNewTargetId(null)
      setRevealedDraftToken(false)
    } finally {
      setSavingTarget(false)
    }
  }
  const removeTarget = async (id: string) => {
    if (switching) return
    if (runningTargetId === id) {
      await disconnect(true)
    }
    if (editingTargetId === id) cancelEditTarget()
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
    if (editingTargetId) {
      notify('请先保存或取消当前正在编辑的被控端', true)
      return
    }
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
      setServiceStopped(false)
      VisitorService.GetStatus().then((r) => setVisitorStatus(new ServiceResult(r))).catch(() => {})
    }
  }
  const stopService = async () => {
    setStoppingService(true)
    const res = await run(() => VisitorService.StopService(), '特权服务已停止，WinTUN 与分流路由已清理')
    setStoppingService(false)
    if (res !== null) {
      setServiceStopped(true)
      setVisitorStatus(new ServiceResult({ ok: false, message: '特权服务已停止' }))
    }
  }

  // ---- File transfer (visitor -> controlled end) ----
  const selectFile = async () => {
    const res = await run(() => FileTransferService.SelectFile())
    if (res) {
      const f = res as unknown as PickedFile
      if (f.path) {
        setPickedFile(f)
        setTransfer(null)
      }
    }
  }
  const startTransfer = async () => {
    if (!pickedFile) return
    setTransferBusy(true)
    try {
      const raw = await FileTransferService.Start(pickedFile.path)
      const r = raw as unknown as VisitorResult
      pushLogLines(r.logs)
      if (r.ok) {
        if (r.transfer) setTransfer({ ...r.transfer })
        notify(r.message || '文件传输已开始')
      } else {
        notify(r.message || '文件传输启动失败', true)
      }
    } catch (e) {
      notify(String(e), true)
    } finally {
      setTransferBusy(false)
    }
  }
  const cancelTransfer = async () => {
    if (!transfer || transfer.state !== 'running') return
    setCancellingTransfer(true)
    try {
      const raw = await FileTransferService.Cancel(transfer.id)
      const r = raw as unknown as VisitorResult
      pushLogLines(r.logs)
      if (r.transfer) setTransfer({ ...r.transfer })
      if (!r.ok) notify(r.message || '取消传输失败', true)
    } catch (e) {
      notify(String(e), true)
    } finally {
      setCancellingTransfer(false)
    }
  }

  const vStatus = visitorStatus?.status as ServiceStatus | undefined
  const vRoutes = visitorStatus?.routes || []
  // The privileged service reports which target it actually started; never
  // infer the active connection from the locally selected row alone.
  const runningTargetId = vStatus?.running ? (vStatus.target_id || targets.selected) : ''
  const connectedTargetId = vStatus?.connected ? runningTargetId : ''
  const selectedTarget = targetRows.find((t) => t.id === runningTargetId || t.id === targets.selected)
  const transferActive = transfer?.state === 'running'
  const transferPercent = transfer
    ? (transfer.state === 'completed'
      ? 100
      : transfer.file_size > 0
        ? Math.min(100, Math.round((transfer.bytes_sent / transfer.file_size) * 1000) / 10)
        : 0)
    : 0
  const visibleLogs = logFilter.trim()
    ? logs.filter((l) => l.toLowerCase().includes(logFilter.trim().toLowerCase()))
    : logs
  // Onboarding steps: server address must be configured before the login
  // form is shown; once logged in only the username is shown on the main view.
  const sysConfigured = sysStatus.configured && !!sys.server_address.trim()
  const sysStep: 'loading' | 'server' | 'login' | 'ready' =
    !booted ? 'loading' : !sysConfigured ? 'server' : !sysStatus.logged_in ? 'login' : 'ready'
  const currentUserName = sysStatus.username || loginUser || sys.username
  const sysTabLabel = sysStep === 'ready' ? '系统设置' : sysStep === 'login' ? '用户登录' : sysStep === 'server' ? '配置服务端' : '系统配置'
  const navLabel = (id: Tab) => (id === 'system' ? sysTabLabel
    : ({ agent: '被控端 Agent', visitor: '访问端 Visitor', transfer: '文件传输', logs: '实时日志' } as Record<string, string>)[id] || '')

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand"><img className="brand-logo" src="/logo.svg" alt="TunnelFly" /><div>
          <div className="brand-title">TunnelFly</div><div className="brand-sub">Windows Desktop</div>
        </div></div>
        <nav className="nav">
          {(['system', 'agent', 'visitor', 'transfer', 'logs'] as Tab[])
            .map((id) => (
              <button key={id} className={tab === id ? 'active' : ''} onClick={() => setTab(id)}>{navLabel(id)}</button>
            ))}
        </nav>
        <div className="side-foot">
          <div>{sysStatus.logged_in ? '当前用户' : '服务端地址'}</div>
          <div className="mono side-foot-value" title={sysStatus.logged_in ? currentUserName : (sysConfigured ? sys.server_address : '未配置服务端地址')}
            onClick={() => setTab('system')}>
            {sysStatus.logged_in ? currentUserName : (sysConfigured ? sys.server_address : '未配置')}
          </div>
          <div style={{ marginTop: 8 }}>关闭窗口最小化到托盘，后台隧道继续运行。</div>
          <div className="row" style={{ marginTop: 10 }}>
            <button className="btn sm" onClick={() => run(() => UpdateService.Check(), '已发起更新检查，请在更新窗口查看结果')}>检查更新</button>
            <span>{appVersion || 'dev'}</span>
          </div>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <h2>{navLabel(tab)}</h2>
          <div className="row">
            <span className={`status-pill link ${sysStatus.logged_in ? 'ok' : 'err'}`}
              onClick={() => setTab('system')} title={sysStatus.error || '点击前往系统设置'}>
              <span className="status-dot" />{sysStatus.logged_in ? currentUserName : '未登录'}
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
            sysStep === 'loading' ? (
              <div className="card muted">正在读取本地配置...</div>
            ) : sysStep === 'server' ? (
              <div className="setup-wrap">
                <SetupSteps current={0} />
                <div className="card setup-card">
                  <div className="setup-head">
                    <h3>配置服务端地址</h3>
                    <p className="muted">首次使用请先填写 TunnelFly 服务端地址。TLS 证书已内嵌于客户端，无需额外配置证书。</p>
                  </div>
                  <div className="field">
                    <label>服务端地址（以 wss:// 开头）</label>
                    <input className="mono setup-input" value={addrDraft} onChange={(e) => setAddrDraft(e.target.value)}
                      placeholder="wss://server.example.com:8443" autoFocus
                      onKeyDown={(e) => { if (e.key === 'Enter' && !savingAddr) saveServerAddress(addrDraft, '服务端地址已保存，请继续登录') }} />
                  </div>
                  <div className="row setup-actions">
                    <button className="btn primary setup-submit" disabled={savingAddr}
                      onClick={() => saveServerAddress(addrDraft, '服务端地址已保存，请继续登录')}>
                      {savingAddr ? '保存中...' : '保存并继续'}
                    </button>
                    <span className="muted">保存后自动进入用户登录流程。</span>
                  </div>
                </div>
              </div>
            ) : sysStep === 'login' ? (
              <div className="setup-wrap">
                <SetupSteps current={1} />
                <div className="card setup-card">
                  <div className="setup-head">
                    <h3>登录用户账号</h3>
                    <p className="muted">使用服务端上的用户账号登录，登录成功后即可使用访问端与文件传输功能。</p>
                  </div>
                  <div className="server-chip">
                    <span className="server-chip-label">服务端</span>
                    {editingAddr ? (
                      <>
                        <input className="mono" value={addrDraft} onChange={(e) => setAddrDraft(e.target.value)}
                          placeholder="wss://server.example.com:8443" autoFocus />
                        <button className="btn sm primary" disabled={savingAddr}
                          onClick={async () => { if (await saveServerAddress(addrDraft, '服务端地址已更新')) setEditingAddr(false) }}>
                          {savingAddr ? '保存中...' : '保存'}
                        </button>
                        <button className="btn sm" onClick={() => setEditingAddr(false)} disabled={savingAddr}>取消</button>
                      </>
                    ) : (
                      <>
                        <span className="mono server-chip-addr" title={sys.server_address}>{sys.server_address}</span>
                        <button className="btn sm" onClick={() => { setAddrDraft(sys.server_address); setEditingAddr(true) }}>修改</button>
                      </>
                    )}
                  </div>
                  <div className="field">
                    <label>用户名</label>
                    <input value={loginUser} onChange={(e) => setLoginUser(e.target.value)} placeholder="admin" autoFocus />
                  </div>
                  <div className="field">
                    <label>密码</label>
                    <input type="password" value={loginPass} onChange={(e) => setLoginPass(e.target.value)}
                      placeholder="输入密码"
                      onKeyDown={(e) => { if (e.key === 'Enter' && !loggingIn) login() }} />
                  </div>
                  {sysStatus.error && <div className="alert err" style={{ marginBottom: 10 }}>{sysStatus.error}</div>}
                  <div className="row setup-actions">
                    <button className="btn primary setup-submit" onClick={login} disabled={loggingIn}>
                      {loggingIn ? '登录中...' : '登录'}
                    </button>
                    <span className="muted">用户名和密码经 Windows DPAPI 加密保存在本机，下次启动可自动登录。</span>
                  </div>
                </div>
              </div>
            ) : (
              <div className="account-wrap">
                <div className="card account-card">
                  <div className="account-avatar">{(currentUserName || '?').slice(0, 1).toUpperCase()}</div>
                  <div className="account-meta">
                    <div className="account-label">当前用户</div>
                    <div className="account-name">{currentUserName}</div>
                  </div>
                  {sysStatus.role && <span className="status-pill">{sysStatus.role}</span>}
                </div>
                <div className="card settings-card">
                  <div className="card-head">
                    <div className="section-title"><h3>设置</h3><Hint text="修改服务端地址后当前登录会话会失效，需要重新登录；退出登录会清除本机保存的登录密码，下次启动需要重新输入密码。" /></div>
                  </div>
                  <div className="setting-row">
                    <div className="setting-info">
                      <div className="setting-title">服务端地址</div>
                      {editingAddr ? (
                        <div className="row" style={{ marginTop: 6 }}>
                          <input className="mono" style={{ flex: 1, minWidth: 220 }} value={addrDraft}
                            onChange={(e) => setAddrDraft(e.target.value)} placeholder="wss://server.example.com:8443" autoFocus
                            onKeyDown={(e) => { if (e.key === 'Enter' && !savingAddr) saveServerAddress(addrDraft, '服务端地址已更新，请重新登录').then((ok) => { if (ok) setEditingAddr(false) }) }} />
                          <button className="btn sm primary" disabled={savingAddr}
                            onClick={async () => { if (await saveServerAddress(addrDraft, '服务端地址已更新，请重新登录')) setEditingAddr(false) }}>
                            {savingAddr ? '保存中...' : '保存'}
                          </button>
                          <button className="btn sm" onClick={() => setEditingAddr(false)} disabled={savingAddr}>取消</button>
                        </div>
                      ) : (
                        <div className="mono muted setting-value">{sys.server_address}</div>
                      )}
                    </div>
                    {!editingAddr && <button className="btn sm" onClick={() => { setAddrDraft(sys.server_address); setEditingAddr(true) }}>修改</button>}
                  </div>
                  <div className="setting-row">
                    <div className="setting-info">
                      <div className="setting-title">退出登录</div>
                      <div className="muted setting-value">退出当前账号并返回登录页面</div>
                    </div>
                    <button className="btn danger" onClick={logout}>退出登录</button>
                  </div>
                  {sysStatus.error && <div className="alert err" style={{ marginBottom: 0, marginTop: 10 }}>{sysStatus.error}</div>}
                </div>
              </div>
            )
          )}

          {tab === 'agent' && (
            <>
              {!sys.server_address?.trim() && <div className="alert err">
                尚未配置服务端地址：被控端只需服务端地址即可启动，无需用户登录。请先在「系统配置 / 登录」页填写服务端地址。
                <button className="btn sm" style={{ marginLeft: 10 }} onClick={() => setTab('system')}>前往系统配置</button>
              </div>}
              {agentStatus.error && <div className="alert err">{agentStatus.detail}</div>}

              <div className="card">
                <div className="card-head">
                  <div className="section-title"><h3>客户端身份</h3><Hint text="一个客户端只运行一个被控端 Agent，无需用户名和密码。主机ID 首次启动时自动生成并保存在本机（启动日志会打印），配对 Token 需在配置文件 / 本页填写，未配置时启动会报错；启动后上报主机ID 与 Token 登记，访问端输入主机ID 和配对 Token 即可连接，管理端「客户端」页也可查看 Token。" /></div>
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
                  <div className="field compact"><label>主机ID（自动生成）</label>
                    <div className="row">
                      <input className="mono" value={agentStatus.host_id || end.host_id || ''} readOnly placeholder="首次启动后自动生成" style={{ flex: 1, minWidth: 180 }} />
                      <button className="btn sm" onClick={() => { const v = agentStatus.host_id || end.host_id; navigator.clipboard?.writeText(v); notify('主机ID已复制') }} disabled={!(agentStatus.host_id || end.host_id)}>复制</button>
                    </div>
                  </div>
                </div>
                <div className="field compact" style={{ marginTop: 12 }}>
                  <label>配对 Token（需在配置文件中配置，留空启动会报错）</label>
                  <div className="row">
                    <input className="mono" value={end.token} onChange={(e) => updateEnd({ token: e.target.value })} placeholder="tkn_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" style={{ flex: 1, minWidth: 180 }} />
                    <button className="btn sm" onClick={() => { const v = end.token || agentStatus.token || ''; navigator.clipboard?.writeText(v); notify('配对 Token 已复制') }} disabled={!(end.token || agentStatus.token)}>复制</button>
                    <button className="btn sm" onClick={saveEnd}>仅保存</button>
                  </div>
                </div>
                <div className="field compact" style={{ marginTop: 12 }}>
                  <label>文件接收目录（访问端向本机传输文件时保存到此目录）</label>
                  <input value={end.receive_dir || ''} onChange={(e) => updateEnd({ receive_dir: e.target.value })}
                    placeholder={agentStatus.receive_dir || '留空使用默认：下载\\TunnelFly'} />
                  {agentStatus.receive_dir && <span className="mono muted">当前生效：{agentStatus.receive_dir}</span>}
                </div>
              </div>

              <div className="card">
                <div className="card-head">
                  <div className="section-title"><h3>可访问网段（{(end.routes || []).length}）</h3><Hint text="声明该被控端可访问的内网 CIDR 与端口策略，启动后上报服务端并下发给持有同一主机ID 与配对 Token 的访问端；禁止 0.0.0.0/0，前缀长度需 ≥ 8。修改网段后请重启被控端以重新上报。" /></div>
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
                  <div className="section-title"><h3>目标被控端</h3><Hint text="输入被控端自动生成并上报的主机ID 与配置的配对 Token（管理端「客户端」页也可查看），任意已登录用户均可连接该被控端；同一时刻只能连接一个被控端，切换目标时会自动断开旧连接并清理其分流路由。列表默认只读展示，点击某行的「编辑」即可修改该行配置。" /></div>
                  <div className="row">
                    {editingTargetId && <span className="status-pill warn"><span className="status-dot" />正在编辑，保存后生效</span>}
                    <button className="btn sm primary" onClick={addTarget}
                      disabled={switching || savingTarget || !!editingTargetId}>+ 添加被控端</button>
                  </div>
                </div>
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>名称</th><th>主机ID</th><th>配对 Token</th><th>状态</th><th>操作</th></tr></thead>
                    <tbody>
                      {targetRows.map((t) => {
                        const selected = targets.selected === t.id
                        const active = connectedTargetId === t.id
                        const reconnecting = runningTargetId === t.id && !active
                        const incomplete = !t.host_id?.trim() || !t.token?.trim()
                        const editing = editingTargetId === t.id && targetDraft !== null
                        const busy = switching || savingTarget
                        if (editing && targetDraft) {
                          const draftIncomplete = !targetDraft.host_id.trim() || !targetDraft.token.trim()
                          return (
                            <tr key={t.id} className="editing-row">
                              <td><input value={targetDraft.name} onChange={(e) => patchDraft({ name: e.target.value })}
                                placeholder="例如：办公室主机" /></td>
                              <td><input className="mono" value={targetDraft.host_id}
                                onChange={(e) => patchDraft({ host_id: e.target.value })}
                                placeholder="HOST-XXXX-XXXX-XXXX-XXXX" /></td>
                              <td>
                                <div className="token-cell">
                                  <input className="mono" type={revealedDraftToken ? 'text' : 'password'}
                                    value={targetDraft.token}
                                    onChange={(e) => patchDraft({ token: e.target.value })}
                                    placeholder="被控端上报的配对 token"
                                    onKeyDown={(e) => { if (e.key === 'Enter' && !savingTarget) saveEditTarget() }} />
                                  <button type="button" className="icon-btn" title={revealedDraftToken ? '隐藏 token' : '显示明文 token'}
                                    aria-label={revealedDraftToken ? '隐藏 token' : '显示明文 token'} aria-pressed={revealedDraftToken}
                                    onClick={() => setRevealedDraftToken((v) => !v)}>
                                    {revealedDraftToken ? <EyeOffIcon /> : <EyeIcon />}
                                  </button>
                                </div>
                              </td>
                              <td><span className={`status-pill ${draftIncomplete ? 'err' : active ? 'ok' : reconnecting ? 'warn' : ''}`}>
                                {draftIncomplete ? '待填写主机ID/Token' : active ? '当前连接' : reconnecting ? '被控端离线 / 重连中' : '未连接'}
                              </span></td>
                              <td><div className="row">
                                <button className="btn sm primary" onClick={saveEditTarget} disabled={savingTarget}>
                                  {savingTarget ? '保存中...' : '保存'}
                                </button>
                                <button className="btn sm" onClick={cancelEditTarget} disabled={savingTarget}>取消</button>
                              </div></td>
                            </tr>
                          )
                        }
                        return (
                          <tr key={t.id} className={(active || reconnecting || selected) ? 'selected-row' : ''}>
                            <td><span className={t.name ? 'target-name' : 'muted'}>{t.name || '未命名'}</span></td>
                            <td className="mono">{t.host_id || <span className="muted">未填写</span>}</td>
                            <td className="mono">
                              {t.token
                                ? <span className="token-mask" title="已配置配对 Token，点击「编辑」查看或修改">••••••••••••</span>
                                : <span className="muted">未配置</span>}
                            </td>
                            <td><span className={`status-pill ${incomplete ? 'err' : active ? 'ok' : reconnecting ? 'warn' : ''}`}>{incomplete ? '待填写主机ID/Token' : active ? '当前连接' : reconnecting ? '被控端离线 / 重连中' : '未连接'}</span></td>
                            <td><div className="row">
                              {runningTargetId === t.id
                                ? <button className="btn sm danger" onClick={() => disconnect()} disabled={busy || !!editingTargetId}>断开连接</button>
                                : <button className="btn sm primary" onClick={() => connectTarget(t.id)}
                                  disabled={busy || !!editingTargetId || incomplete}
                                  title={!sysStatus.logged_in ? '请先登录用户账号' : incomplete ? '请先填写主机ID与配对 token' : ''}>连接</button>}
                              <button className="btn sm" onClick={() => startEditTarget(t)} disabled={busy || !!editingTargetId}>编辑</button>
                              <button className="btn sm danger" onClick={() => removeTarget(t.id)} disabled={busy || !!editingTargetId}>删除</button>
                            </div></td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
                {targetRows.length === 0 && <div className="muted" style={{ padding: 8 }}>尚未添加目标被控端，点击「+ 添加被控端」填写名称、主机ID 与配对 token。</div>}
              </div>

              <div className="card">
                <div className="card-head">
                  <div className="section-title"><h3>特权服务状态</h3><Hint text="主机流量代理由 LocalSystem 特权服务 TunnelFlyVisitor 创建 WinTUN 适配器与分流路由，GUI 通过受 ACL 保护的命名管道控制它；GUI 本身无需管理员权限。可在此查看服务状态、停止特权服务（UAC 提权，停止时自动释放 WinTUN 适配器与分流路由）或清理残留路由。" /></div>
                  <div className="row">
                    <span className={`status-pill ${installing ? '' : visitorStatus?.ok ? 'ok' : serviceStopped ? 'warn' : 'err'}`}>{installing ? '安装中（请确认 UAC）' : visitorStatus?.ok ? 'IPC 已连接' : serviceStopped ? '服务已停止' : '服务未就绪'}</span>
                    {!visitorStatus?.ok && <button className="btn sm primary" onClick={installService} disabled={installing || stoppingService}>{installing ? '安装中...' : serviceStopped ? '启动特权服务' : '一键安装服务'}</button>}
                    {visitorStatus?.ok && <button className="btn sm danger" onClick={stopService} disabled={stoppingService || switching}>{stoppingService ? '停止中（请确认 UAC）' : '停止特权服务'}</button>}
                    <button className="btn sm" onClick={cleanupRoutes} disabled={switching || stoppingService}>清理残留路由</button>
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
                {visitorStatus && !visitorStatus.ok && !installing && !serviceStopped && <div className="alert err" style={{ marginBottom: 0, marginTop: 8 }}>{visitorStatus.message}</div>}
                {serviceStopped && !visitorStatus?.ok && <div className="muted" style={{ marginTop: 8 }}>特权服务已停止，WinTUN 适配器与分流路由已释放；需要时可点击「启动特权服务」重新安装并启动。</div>}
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

          {tab === 'transfer' && (
            <>
              {!sysStatus.logged_in && <div className="alert err">
                尚未登录用户账号：请先在「系统配置 / 登录」页登录，再向被控端传输文件。
                <button className="btn sm" style={{ marginLeft: 10 }} onClick={() => setTab('system')}>前往系统配置</button>
              </div>}
              {sysStatus.logged_in && !connectedTargetId && <div className="alert info">
                当前未连接目标被控端：请先在「访问端 Visitor」页连接目标，连接成功后即可发送文件。
                <button className="btn sm" style={{ marginLeft: 10 }} onClick={() => setTab('visitor')}>前往访问端</button>
              </div>}

              <div className="transfer-layout">
                <div className="transfer-main">
                  <div className="card transfer-card">
                    <div className="card-head">
                      <div className="section-title"><h3>发送文件到被控端</h3><Hint text="选择本机单个文件后点击「传输」，文件会经现有加密隧道发送到当前连接的目标被控端，并保存到被控端的文件接收目录；同名文件不会覆盖，自动追加 (1)、(2) 等序号。" /></div>
                      <span className={`status-pill ${connectedTargetId ? 'ok' : ''}`}>
                        <span className="status-dot" />{connectedTargetId ? '隧道已就绪' : '未连接被控端'}
                      </span>
                    </div>

                    <div className={`transfer-drop ${pickedFile ? 'has-file' : ''}`}>
                      <div className="transfer-drop-icon"><FileIcon size={22} /></div>
                      {pickedFile ? (
                        <div className="transfer-drop-meta">
                          <div className="picked-name" title={pickedFile.path}>{pickedFile.name}</div>
                          <div className="picked-path mono muted" title={pickedFile.path}>{pickedFile.path}</div>
                        </div>
                      ) : (
                        <div className="transfer-drop-meta">
                          <div className="transfer-drop-title">尚未选择文件</div>
                          <div className="muted">选择一个本机文件，经加密隧道发送到当前目标被控端</div>
                        </div>
                      )}
                      {pickedFile && <span className="transfer-size mono">{formatBytes(pickedFile.size)}</span>}
                      <button className="btn" onClick={selectFile} disabled={transferActive || transferBusy}>
                        {pickedFile ? '重新选择' : '选择文件'}
                      </button>
                    </div>

                    <div className="transfer-dest">
                      <div className="transfer-dest-item">
                        <span className="transfer-dest-label">目标被控端</span>
                        <span className="transfer-dest-value">
                          {connectedTargetId ? (
                            <>
                              <span className="transfer-dest-name">{selectedTarget?.name || '已连接被控端'}</span>
                              {selectedTarget?.host_id && <span className="mono muted">{selectedTarget.host_id}</span>}
                            </>
                          ) : <span className="muted">未连接（请先前往访问端连接目标）</span>}
                        </span>
                      </div>
                      <div className="transfer-dest-item">
                        <span className="transfer-dest-label">接收位置</span>
                        <span className="transfer-dest-value muted">被控端文件接收目录（同名自动编号，不覆盖）</span>
                      </div>
                    </div>

                    <div className="transfer-actionbar">
                      <div className="transfer-note muted">同一时刻仅支持 1 个传输任务，文件内容会做 SHA-256 完整性校验。</div>
                      <div className="row">
                        {transferActive && (
                          <button className="btn danger" onClick={cancelTransfer} disabled={cancellingTransfer}>
                            {cancellingTransfer ? '正在取消...' : '取消传输'}
                          </button>
                        )}
                        <button className="btn primary transfer-submit" onClick={startTransfer}
                          disabled={!pickedFile || !connectedTargetId || transferActive || transferBusy || switching}>
                          {transferBusy && !transferActive ? '正在启动...' : transferActive ? '传输中...' : '开始传输'}
                        </button>
                      </div>
                    </div>

                    {transfer && (
                      <div className={`transfer-panel state-${transfer.state}`}>
                        <div className="transfer-panel-head">
                          <div className="transfer-panel-title">
                            <span className="transfer-panel-icon"><FileIcon size={18} /></span>
                            <div className="transfer-panel-meta">
                              <div className="picked-name" title={transfer.file_name}>{transfer.file_name}</div>
                              <div className="mono muted">{formatBytes(transfer.file_size)}</div>
                            </div>
                          </div>
                          <span className={`status-pill ${transfer.state === 'completed' ? 'ok' : transfer.state === 'failed' ? 'err' : transfer.state === 'running' ? 'warn' : ''}`}>
                            <span className="status-dot" />{transferStateLabel(transfer.state)}
                          </span>
                        </div>

                        <div className="transfer-progress-row">
                          <div className="progress-track">
                            <div className={`progress-fill ${transfer.state}`} style={{ width: `${transferPercent}%` }} />
                          </div>
                          <span className="transfer-percent">{transferPercent.toFixed(1)}%</span>
                        </div>
                        <div className="transfer-progress-meta mono muted">
                          <span>已发送 {formatBytes(transfer.bytes_sent)} / {formatBytes(transfer.file_size)}</span>
                          <span>剩余 {formatBytes(Math.max(0, transfer.file_size - transfer.bytes_sent))}</span>
                        </div>

                        {transfer.state === 'completed' && transfer.saved_path && (
                          <div className="transfer-result ok">
                            <div><span className="label">已保存到被控端：</span></div>
                            <div className="mono transfer-saved-path">{transfer.saved_path}</div>
                            {transfer.transport && (
                              <div className="mono transfer-sha">
                                传输路径：{transfer.transport === 'p2p' ? 'P2P 直连（不经服务器）' : '服务器中转（P2P 不可用或已降级）'}
                              </div>
                            )}
                            {transfer.sha256 && <div className="mono transfer-sha">SHA-256：{transfer.sha256}</div>}
                          </div>
                        )}
                        {transfer.state === 'failed' && (
                          <div className="transfer-result err">{transfer.message || '文件传输失败'}</div>
                        )}
                        {transfer.state === 'cancelled' && (
                          <div className="transfer-result info">{transfer.message || '已取消传输'}</div>
                        )}
                        {transfer.state === 'running' && (
                          <div className="muted transfer-running-tip">文件正在通过加密通道发送到被控端（优先 P2P 直连，失败自动经服务器中转），请保持访问端连接，不要关闭程序或断开当前目标。</div>
                        )}
                      </div>
                    )}
                  </div>
                </div>

                <aside className="transfer-side">
                  <div className="card transfer-check">
                    <div className="section-title"><h3>传输准备</h3></div>
                    <div className="check-list">
                      <div className={`check-item ${sysStatus.logged_in ? 'ok' : ''}`}>
                        <span className="check-dot" /><span>用户账号</span>
                        <span className="check-val">{sysStatus.logged_in ? `已登录 ${sysStatus.username}` : '未登录'}</span>
                      </div>
                      <div className={`check-item ${connectedTargetId ? 'ok' : ''}`}>
                        <span className="check-dot" /><span>目标被控端</span>
                        <span className="check-val">{connectedTargetId ? (selectedTarget?.name || '已连接') : '未连接'}</span>
                      </div>
                      <div className={`check-item ${pickedFile ? 'ok' : ''}`}>
                        <span className="check-dot" /><span>待传文件</span>
                        <span className="check-val mono">{pickedFile ? formatBytes(pickedFile.size) : '未选择'}</span>
                      </div>
                    </div>
                  </div>

                  <div className="card transfer-tips-card">
                    <div className="section-title"><h3>传输说明</h3></div>
                    <ol className="transfer-tips">
                      <li>文件由访问端经服务端转发到当前连接的目标被控端，不经过服务端磁盘，也不需要被控端开放入站端口。</li>
                      <li>被控端把文件保存到其「文件接收目录」（在「被控端 Agent」页配置，默认是用户下载目录下的 TunnelFly 文件夹）。</li>
                      <li>传输过程中取消或隧道断开时，被控端会删除临时文件，不会留下半截文件；重名文件自动追加序号，不覆盖已有文件。</li>
                    </ol>
                  </div>
                </aside>
              </div>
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
              <div className="logbox" ref={logBoxRef}>
                {visibleLogs.length === 0 ? '等待隧道事件...' : visibleLogs.join('\n')}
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
