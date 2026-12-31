import { useEffect, useState } from 'react'
import { api, type AuditEntry } from '../api'
import type { PageProps } from '../App'

const nn = (v: { Int64: number; Valid: boolean } | null) => v?.Valid ? String(v.Int64) : '—'
const ns = (v: { String: string; Valid: boolean } | null) => v?.Valid ? v.String : '—'

export default function Audit({ notify }: PageProps) {
  const [entries, setEntries] = useState<AuditEntry[]>([])
  const [limit, setLimit] = useState(100)
  const [filter, setFilter] = useState('')

  const load = () => api.audit(limit).then(setEntries).catch((e) => notify((e as Error).message, true))
  useEffect(() => { load() }, [limit, notify])

  const rows = filter
    ? entries.filter((e) => JSON.stringify(e).toLowerCase().includes(filter.toLowerCase()))
    : entries

  return (
    <div className="card">
      <div className="card-head">
        <h3>审计日志</h3>
        <div className="row">
          <input className="search-input" placeholder="过滤 IP / 动作 / 结果" value={filter} onChange={(e) => setFilter(e.target.value)} />
          <select className="limit-select" value={limit} onChange={(e) => setLimit(Number(e.target.value))}>
            <option value={50}>最近 50</option>
            <option value={100}>最近 100</option>
            <option value={500}>最近 500</option>
            <option value={1000}>最近 1000</option>
          </select>
          <button className="btn" onClick={load}>刷新</button>
        </div>
      </div>
      <div className="table-wrap">
        <table className="resp">
          <thead><tr>
            <th>时间</th><th>动作</th><th>结果</th><th>用户 / 客户端</th>
            <th>源地址</th><th>目标地址</th><th>模式 / 协议</th><th>流量 / 耗时</th><th>原因</th>
          </tr></thead>
          <tbody>
            {rows.map((e, i) => (
              <tr key={i}>
                <td className="mono" data-label="时间">{e.ts.replace('T', ' ').slice(0, 19)}</td>
                <td className="mono" data-label="动作">{e.action}</td>
                <td data-label="结果"><span className={`badge ${e.result === 'allow' || e.result === 'ok' ? 'ok' : e.result === 'deny' ? 'err' : 'info'}`}>{e.result}</span></td>
                <td className="mono" data-label="用户 / 客户端">U:{nn(e.user_id)} C:{nn(e.client_id)}</td>
                <td className="mono" data-label="源地址">{ns(e.src_ip)}:{nn(e.src_port)}</td>
                <td className="mono" data-label="目标地址">{ns(e.dst_ip)}:{nn(e.dst_port)}</td>
                <td className="mono" data-label="模式 / 协议">{ns(e.access_mode) || 'service'} / {ns(e.protocol)}</td>
                <td className="mono" data-label="流量 / 耗时">↑{e.bytes_out} ↓{e.bytes_in} / {e.duration_ms}ms</td>
                <td className="mono" data-label="原因">{ns(e.reason)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {rows.length === 0 && <div className="empty">暂无审计记录</div>}
      </div>
    </div>
  )
}
