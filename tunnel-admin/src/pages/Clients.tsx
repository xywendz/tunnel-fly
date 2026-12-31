import { Fragment, useCallback, useEffect, useState } from 'react'
import { api, type Client, type Route, type Service, type VisitorSession } from '../api'
import type { PageProps } from '../App'

type Tab = 'agent' | 'visitor'

const fmtTime = (v?: string) => (v ? v.replace('T', ' ').slice(0, 19) : '—')

export default function Clients({ canEdit, notify }: PageProps) {
  const [tab, setTab] = useState<Tab>('agent')
  const [clients, setClients] = useState<Client[]>([])
  const [visitors, setVisitors] = useState<VisitorSession[]>([])
  const [open, setOpen] = useState<number | null>(null)
  const [services, setServices] = useState<Service[]>([])
  const [routes, setRoutes] = useState<Route[]>([])
  const [tokens, setTokens] = useState<Record<number, string>>({})
  const [revealed, setRevealed] = useState<number | null>(null)
  const [loadingToken, setLoadingToken] = useState<number | null>(null)

  const load = useCallback(() => {
    Promise.all([api.clients(), api.visitors()])
      .then(([c, v]) => { setClients(c || []); setVisitors(v || []) })
      .catch((e) => notify((e as Error).message, true))
  }, [notify])

  useEffect(() => {
    load()
    const timer = setInterval(load, 10000)
    return () => clearInterval(timer)
  }, [load])

  const refresh = () => {
    load()
    if (tab === 'agent' && open !== null) {
      Promise.all([api.clientServices(open), api.clientRoutes(open)])
        .then(([s, r]) => { setServices(s || []); setRoutes(r || []) })
        .catch((e) => notify((e as Error).message, true))
    }
  }

  const expand = async (id: number) => {
    if (open === id) { setOpen(null); return }
    setOpen(id)
    try {
      const [s, r] = await Promise.all([api.clientServices(id), api.clientRoutes(id)])
      setServices(s || []); setRoutes(r || [])
    } catch (e) { notify((e as Error).message, true) }
  }

  const run = async (fn: () => Promise<unknown>, msg: string) => {
    try { await fn(); notify(msg); load() } catch (e) { notify((e as Error).message, true) }
  }

  const viewToken = async (id: number) => {
    if (tokens[id]) { setRevealed(revealed === id ? null : id); return }
    setLoadingToken(id)
    try {
      const d = await api.clientToken(id)
      setTokens((m) => ({ ...m, [id]: d.token }))
      setRevealed(id)
    } catch (e) {
      notify((e as Error).message, true)
    } finally {
      setLoadingToken(null)
    }
  }

  return (
    <div className="card">
      <div className="tabs">
        <button className={`tab ${tab === 'agent' ? 'active' : ''}`} onClick={() => setTab('agent')}>
          被控端<span className="count">{clients.length}</span>
        </button>
        <button className={`tab ${tab === 'visitor' ? 'active' : ''}`} onClick={() => setTab('visitor')}>
          访问端<span className="count">{visitors.length}</span>
        </button>
      </div>

      {tab === 'agent' ? (
        <>
          <div className="card-head">
            <h3>被控端客户端</h3>
            <div className="row">
              <span className="muted">点击「详情」查看该客户端注册的服务与主机代理网段；点击「查看 Token」可查看并复制配对凭据（每 10 秒自动刷新）</span>
              <button className="btn sm" onClick={refresh}>刷新</button>
            </div>
          </div>
          <div className="table-wrap">
            <table className="resp">
              <thead><tr><th>ID</th><th>主机ID</th><th>名称</th><th>系统 / 架构</th><th>状态</th><th>配对 Token</th><th>最近上线</th><th>来源 IP</th><th>操作</th></tr></thead>
              <tbody>
                {clients.map((c) => (
                  <Fragment key={c.id}>
                    <tr>
                      <td className="mono" data-label="ID">{c.id}</td>
                      <td className="mono" data-label="主机ID">
                        {c.host_id ? (
                          <div className="row">
                            <span>{c.host_id}</span>
                            <button className="btn sm" onClick={() => { navigator.clipboard?.writeText(c.host_id); notify('主机ID已复制') }}>复制</button>
                          </div>
                        ) : '—'}
                      </td>
                      <td data-label="名称">{c.name}</td>
                      <td className="mono" data-label="系统 / 架构">{c.os} / {c.arch}</td>
                      <td data-label="状态"><span className={`badge ${c.status === 'online' ? 'ok' : 'off'}`}>{c.status}</span></td>
                      <td data-label="配对 Token">
                        {revealed === c.id && tokens[c.id] ? (
                          <div className="row">
                            <span className="mono" style={{ wordBreak: 'break-all', maxWidth: 220 }}>{tokens[c.id]}</span>
                            <button className="btn sm" onClick={() => { navigator.clipboard?.writeText(tokens[c.id]); notify('Token已复制') }}>复制</button>
                            <button className="btn sm" onClick={() => setRevealed(null)}>隐藏</button>
                          </div>
                        ) : canEdit ? (
                          <button className="btn sm" onClick={() => viewToken(c.id)} disabled={loadingToken === c.id}>
                            {loadingToken === c.id ? '加载中...' : '查看 Token'}
                          </button>
                        ) : <span className="muted">无权限</span>}
                      </td>
                      <td className="mono" data-label="最近上线">{c.last_seen?.Valid ? fmtTime(c.last_seen.Time) : '—'}</td>
                      <td className="mono" data-label="来源 IP">{c.last_ip || '—'}</td>
                      <td data-label="操作">
                        <div className="row">
                          <button className="btn sm" onClick={() => expand(c.id)}>{open === c.id ? '收起' : '详情'}</button>
                          {canEdit && <button className="btn sm" onClick={() => run(() => api.disconnectClient(c.id), '已踢下线')}>强制下线</button>}
                          {canEdit && <button className="btn sm danger" onClick={() => {
                            if (confirm(`确认删除客户端 ${c.name}？`)) run(() => api.deleteClient(c.id), '客户端已删除')
                          }}>删除</button>}
                        </div>
                      </td>
                    </tr>
                    {open === c.id && (
                      <tr key={`${c.id}-detail`} className="detail-row">
                        <td colSpan={9} style={{ background: '#f8fafc' }}>
                          <div className="grid detail-grid">
                            <div>
                              <strong>暴露服务（{services.length}）</strong>
                              {services.length === 0 ? <div className="muted">无</div> : (
                                <div className="table-wrap" style={{ marginTop: 8 }}>
                                  <table>
                                    <thead><tr><th>名称</th><th>协议</th><th>本地地址</th><th>公网端口</th><th>状态</th></tr></thead>
                                    <tbody>
                                      {services.map((s) => (
                                        <tr key={s.id}>
                                          <td>{s.name}</td>
                                          <td className="mono">{s.protocol}</td>
                                          <td className="mono">{s.local_ip}:{s.local_port}</td>
                                          <td className="mono">{s.public_port?.Valid ? s.public_port.Int64 : '—'}</td>
                                          <td><span className={`badge ${s.enabled ? 'ok' : 'off'}`}>{s.enabled ? '启用' : '停用'}</span></td>
                                        </tr>
                                      ))}
                                    </tbody>
                                  </table>
                                </div>
                              )}
                            </div>
                            <div>
                              <strong>主机代理网段（{routes.length}）</strong>
                              {routes.length === 0 ? <div className="muted">无</div> : (
                                <div className="table-wrap" style={{ marginTop: 8 }}>
                                  <table>
                                    <thead><tr><th>ID</th><th>名称</th><th>CIDR</th><th>端口策略</th><th>端口</th><th>状态</th></tr></thead>
                                    <tbody>
                                      {routes.map((r) => (
                                        <tr key={r.id}>
                                          <td className="mono">{r.id}</td>
                                          <td>{r.name}</td>
                                          <td className="mono">{r.cidr}</td>
                                          <td className="mono">{r.port_policy}</td>
                                          <td className="mono">{r.ports?.Valid ? r.ports.String : '—'}</td>
                                          <td><span className={`badge ${r.enabled ? 'ok' : 'off'}`}>{r.enabled ? '启用' : '停用'}</span></td>
                                        </tr>
                                      ))}
                                    </tbody>
                                  </table>
                                </div>
                              )}
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
            {clients.length === 0 && <div className="empty">暂无被控端客户端</div>}
          </div>
        </>
      ) : (
        <>
          <div className="card-head">
            <h3>访问端在线会话</h3>
            <div className="row">
              <span className="muted">显示当前已建立连接的访问端会话（每 10 秒自动刷新）</span>
              <button className="btn sm" onClick={refresh}>刷新</button>
            </div>
          </div>
          <div className="table-wrap">
            <table className="resp">
              <thead><tr><th>会话 ID</th><th>访问用户</th><th>目标被控端</th><th>Token</th><th>接入方式</th><th>来源 IP</th><th>连接时间</th><th>活跃连接</th><th>操作</th></tr></thead>
              <tbody>
                {visitors.map((v) => (
                  <tr key={v.id}>
                    <td className="mono" data-label="会话 ID">{v.id}</td>
                    <td data-label="访问用户">{v.username || `#${v.user_id}`}</td>
                    <td data-label="目标被控端">{v.client_name ? `${v.client_name} (#${v.client_id})` : `#${v.client_id}`}</td>
                    <td className="mono" data-label="Token">#{v.token_id}</td>
                    <td data-label="接入方式"><span className="badge info">{v.access_mode || 'host_proxy'}</span></td>
                    <td className="mono" data-label="来源 IP">{v.remote_ip || '—'}</td>
                    <td className="mono" data-label="连接时间">{fmtTime(v.started_at)}</td>
                    <td className="mono" data-label="活跃连接">{v.active_streams}</td>
                    <td data-label="操作">
                      {canEdit && (
                        <button className="btn sm danger" onClick={() =>
                          run(() => api.disconnectVisitor(v.id), '访问端已断开')
                        }>强制下线</button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {visitors.length === 0 && <div className="empty">暂无在线访问端</div>}
          </div>
        </>
      )}
    </div>
  )
}
