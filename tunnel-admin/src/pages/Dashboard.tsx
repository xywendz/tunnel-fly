import { useEffect, useState } from 'react'
import { api, type Client, type Overview } from '../api'
import type { PageProps } from '../App'

export default function Dashboard({ notify }: PageProps) {
  const [stats, setStats] = useState<Overview | null>(null)
  const [clients, setClients] = useState<Client[]>([])

  useEffect(() => {
    Promise.all([api.overview(), api.clients()])
      .then(([s, c]) => { setStats(s); setClients(c || []) })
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
          <div className="stat-label">客户端总数</div>
          <div className="stat">{clients.length}</div>
        </div>
      </div>

      <div className="card">
        <div className="card-head">
          <h3>快速入门</h3>
          <span className="muted">服务端中心路由 · 本期不支持 FTP，文件传输请用 SFTP</span>
        </div>
        <ol style={{ margin: 0, paddingLeft: 20, color: '#334155' }}>
          <li>在「用户管理」创建访问端登录账号；被控端 Agent 无需账号密码，只需在配置文件中填写服务端地址与配对 token（未配置 token 启动报错），主机ID 自动生成并打印在启动日志中。</li>
          <li>被控端上线时自动上报主机ID 与配对 token 并注册内网网段；上线后可在「客户端」页查看主机ID 与配对 token（仅 admin/operator 可查看 Token，查看记审计）。</li>
          <li>访问端 Visitor 使用任意已登录账号并输入目标主机ID 与配对 token，即可连接到对应被控端；可用浏览器/SSH 访问其网段 IP，或配置本地监听端口。</li>
          <li>同一主机ID 只能绑定一个配对 token，同一 token 字符串可用于不同主机（按主机ID域分离）；可在「审计日志」查看连接记录。</li>
        </ol>
      </div>

      <div className="card">
        <div className="card-head"><h3>客户端状态</h3><span className="badge info">{online} 在线 / {clients.length} 总计</span></div>
        {clients.length === 0 ? (
          <div className="empty">尚无被控端连接，请启动 tunnel-agent 或 Windows 桌面端。</div>
        ) : (
          <div className="table-wrap">
            <table className="resp">
              <thead><tr><th>名称</th><th>系统</th><th>状态</th><th>最近上线</th><th>来源 IP</th></tr></thead>
              <tbody>
                {clients.map((c) => (
                  <tr key={c.id}>
                    <td data-label="名称">{c.name}</td>
                    <td className="mono" data-label="系统">{c.os} / {c.arch}</td>
                    <td data-label="状态"><span className={`badge ${c.status === 'online' ? 'ok' : 'off'}`}>{c.status}</span></td>
                    <td className="mono" data-label="最近上线">{c.last_seen?.Valid ? c.last_seen.Time.replace('T', ' ').slice(0, 19) : '—'}</td>
                    <td className="mono" data-label="来源 IP">{c.last_ip || '—'}</td>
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
