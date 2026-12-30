import { Fragment, useEffect, useState } from 'react'
import { api, type Client, type Route, type Service } from '../api'
import type { PageProps } from '../App'

export default function Clients({ canEdit, notify }: PageProps) {
  const [clients, setClients] = useState<Client[]>([])
  const [open, setOpen] = useState<number | null>(null)
  const [services, setServices] = useState<Service[]>([])
  const [routes, setRoutes] = useState<Route[]>([])

  const load = () => api.clients().then(setClients).catch((e) => notify((e as Error).message, true))
  useEffect(() => {
    load()
    const timer = setInterval(load, 10000)
    return () => clearInterval(timer)
  }, [notify])

  const refresh = () => {
    load()
    if (open !== null) {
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

  return (
    <div className="card">
      <div className="card-head">
        <h3>被控端客户端</h3>
        <div className="row">
          <span className="muted">点击「详情」查看该客户端注册的服务与主机代理网段（每 10 秒自动刷新）</span>
          <button className="btn sm" onClick={refresh}>刷新</button>
        </div>
      </div>
      <div className="table-wrap">
        <table>
          <thead><tr><th>ID</th><th>名称</th><th>系统 / 架构</th><th>状态</th><th>Token</th><th>最近上线</th><th>来源 IP</th><th>操作</th></tr></thead>
          <tbody>
            {clients.map((c) => (
              <Fragment key={c.id}>
                <tr>
                  <td className="mono">{c.id}</td>
                  <td>{c.name}</td>
                  <td className="mono">{c.os} / {c.arch}</td>
                  <td><span className={`badge ${c.status === 'online' ? 'ok' : 'off'}`}>{c.status}</span></td>
                  <td className="mono">{c.token_id?.Valid ? `#${c.token_id.Int64}` : '—'}</td>
                  <td className="mono">{c.last_seen?.Valid ? c.last_seen.Time.replace('T', ' ').slice(0, 19) : '—'}</td>
                  <td className="mono">{c.last_ip || '—'}</td>
                  <td>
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
                  <tr key={`${c.id}-detail`}>
                    <td colSpan={8} style={{ background: '#f8fafc' }}>
                      <div className="grid" style={{ gridTemplateColumns: '1fr 1fr' }}>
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
    </div>
  )
}
