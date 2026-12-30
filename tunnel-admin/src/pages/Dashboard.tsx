import { useEffect, useState } from 'react'
import { api, type Client, type Overview, type Token } from '../api'
import type { PageProps } from '../App'

export default function Dashboard({ notify }: PageProps) {
  const [stats, setStats] = useState<Overview | null>(null)
  const [clients, setClients] = useState<Client[]>([])
  const [tokens, setTokens] = useState<Token[]>([])

  useEffect(() => {
    Promise.all([api.overview(), api.clients(), api.tokens()])
      .then(([s, c, t]) => { setStats(s); setClients(c || []); setTokens(t || []) })
      .catch((e) => notify((e as Error).message, true))
  }, [notify])

  const online = clients.filter((c) => c.status === 'online').length

  return (
    <>
      <div className="grid grid-4">
        <div className="card">
          <div className="stat-label">在线被控端</div>
          <div className="stat">{stats?.online_agents ?? '—'}</div>
        </div>
        <div className="card">
          <div className="stat-label">在线访问端</div>
          <div className="stat">{stats?.online_visitors ?? '—'}</div>
        </div>
        <div className="card">
          <div className="stat-label">活跃数据流</div>
          <div className="stat">{stats?.active_streams ?? '—'}</div>
        </div>
        <div className="card">
          <div className="stat-label">客户端 / Token</div>
          <div className="stat">{clients.length} / {tokens.length}</div>
        </div>
      </div>

      <div className="card">
        <div className="card-head">
          <h3>快速入门</h3>
          <span className="muted">服务端中心路由 · 本期不支持 FTP，文件传输请用 SFTP</span>
        </div>
        <ol style={{ margin: 0, paddingLeft: 20, color: '#334155' }}>
          <li>在「用户管理」创建被控端登录账号；在「Token 与 ACL」创建配对 token，并绑定目标客户端与授权用户。</li>
          <li>被控端 Agent 使用账号 + token 连接服务端，注册暴露服务与内网网段。</li>
          <li>访问端 Visitor 使用账号 + token 连接服务端；可直接用浏览器/SSH 访问被控端网段 IP，或配置本地监听端口。</li>
          <li>网段 ACL 为「Agent 声明网段 ∩ token 授权网段」，服务端与被控端双重校验；可在「审计日志」查看连接记录。</li>
        </ol>
      </div>

      <div className="card">
        <div className="card-head"><h3>客户端状态</h3><span className="badge info">{online} 在线 / {clients.length} 总计</span></div>
        {clients.length === 0 ? (
          <div className="empty">尚无被控端连接，请启动 tunnel-agent 或 Windows 桌面端。</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>名称</th><th>系统</th><th>状态</th><th>最近上线</th><th>来源 IP</th></tr></thead>
              <tbody>
                {clients.map((c) => (
                  <tr key={c.id}>
                    <td>{c.name}</td>
                    <td className="mono">{c.os} / {c.arch}</td>
                    <td><span className={`badge ${c.status === 'online' ? 'ok' : 'off'}`}>{c.status}</span></td>
                    <td className="mono">{c.last_seen?.Valid ? c.last_seen.Time.replace('T', ' ').slice(0, 19) : '—'}</td>
                    <td className="mono">{c.last_ip || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  )
}
