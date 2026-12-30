import { useEffect, useState } from 'react'
import { api } from '../api'
import type { PageProps } from '../App'

export default function Settings({ canEdit, notify }: PageProps) {
  const [settings, setSettings] = useState<Record<string, string>>({})
  const [draft, setDraft] = useState<Record<string, string>>({})

  const load = () => api.settings().then((s) => { setSettings(s); setDraft(s) })
    .catch((e) => notify((e as Error).message, true))
  useEffect(() => { load() }, [notify])

  const keys = Object.keys(settings).sort()

  return (
    <div className="card">
      <div className="card-head">
        <h3>全局系统参数</h3>
        {canEdit && <button className="btn primary" onClick={async () => {
          try { await api.putSettings(draft); notify('设置已保存'); load() }
          catch (e) { notify((e as Error).message, true) }
        }}>保存设置</button>}
      </div>
      <p className="muted">密钥类配置项（jwt_secret / token_pepper）由服务端自动管理，不会在界面展示或修改。</p>
      {keys.length === 0 ? (
        <div className="empty">服务端未配置可编辑的额外参数</div>
      ) : (
        <div className="grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))' }}>
          {keys.map((k) => (
            <div className="field" key={k}>
              <label className="mono">{k}</label>
              <input value={draft[k] || ''} disabled={!canEdit} onChange={(e) => setDraft({ ...draft, [k]: e.target.value })} />
            </div>
          ))}
        </div>
      )}
      <div className="alert info" style={{ marginTop: 18, marginBottom: 0 }}>
        服务端监听地址、公网端口池、TLS 证书与管理员密码通过启动参数或 <span className="mono">TUNNEL_*</span> 环境变量配置（Docker Compose 见 <span className="mono">docker-compose.yml</span>）。
      </div>
    </div>
  )
}
