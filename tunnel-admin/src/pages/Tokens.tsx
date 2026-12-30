import { useEffect, useState } from 'react'
import { api, type Client, type Route, type Token, type TokenRouteRule, type User } from '../api'
import type { PageProps } from '../App'

export default function Tokens({ canEdit, notify }: PageProps) {
  const [tokens, setTokens] = useState<Token[]>([])
  const [clients, setClients] = useState<Client[]>([])
  const [users, setUsers] = useState<User[]>([])
  const [showAdd, setShowAdd] = useState(false)
  const [revealed, setRevealed] = useState<{ name: string; token: string } | null>(null)
  const [form, setForm] = useState({
    name: '', client_id: '', expires_hours: '', grant_user_ids: [] as number[],
  })
  const [grantsFor, setGrantsFor] = useState<number | null>(null)
  const [grants, setGrants] = useState<number[]>([])
  const [aclFor, setAclFor] = useState<number | null>(null)
  const [aclClient, setAclClient] = useState<number | null>(null)
  const [aclRoutes, setAclRoutes] = useState<Route[]>([])
  const [aclRules, setAclRules] = useState<TokenRouteRule[]>([])

  const load = () => Promise.all([api.tokens(), api.clients(), api.users()])
    .then(([t, c, u]) => { setTokens(t); setClients(c); setUsers(u) })
    .catch((e) => notify((e as Error).message, true))
  useEffect(() => { load() }, [notify])

  const run = async (fn: () => Promise<unknown>, msg: string) => {
    try { await fn(); notify(msg); await load(); return true }
    catch (e) { notify((e as Error).message, true); return false }
  }

  const createAndReveal = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      const res = await api.createToken({
        name: form.name.trim(),
        client_id: form.client_id ? Number(form.client_id) : null,
        expires_in_seconds: form.expires_hours ? Number(form.expires_hours) * 3600 : undefined,
        grant_user_ids: form.grant_user_ids,
      })
      setRevealed({ name: res.name, token: res.token })
      setForm({ name: '', client_id: '', expires_hours: '', grant_user_ids: [] })
      setShowAdd(false)
      notify('Token 已创建，请立即复制保存，关闭后无法再次查看')
      load()
    } catch (err) { notify((err as Error).message, true) }
  }

  const openGrants = (t: Token) => {
    setGrantsFor(t.id)
    setGrants([t.owner_user_id])
  }

  const openAcl = async (t: Token) => {
    setAclFor(t.id)
    const cid = t.client_id?.Valid ? t.client_id.Int64 : null
    setAclClient(cid)
    try {
      const [rules, routes] = await Promise.all([
        api.getTokenRoutes(t.id),
        cid ? api.clientRoutes(cid) : Promise.resolve([]),
      ])
      setAclRules(rules || [])
      setAclRoutes(routes || [])
    } catch (e) { notify((e as Error).message, true) }
  }

  const toggleGrant = (uid: number) => {
    setGrants((prev) => prev.includes(uid) ? prev.filter((x) => x !== uid) : [...prev, uid])
  }

  return (
    <>
      <div className="card">
        <div className="card-head">
          <h3>配对 Token</h3>
          {canEdit && <button className="btn primary" onClick={() => setShowAdd(true)}>创建 Token</button>}
        </div>
        <div className="alert info">
          访问端凭账号 + token 连接服务端，服务端据此路由到绑定的被控端。网段 ACL 为「被控端声明网段 ∩ token 授权网段」，未配置 token 网段授权时访问端无法建立主机流量代理。
        </div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>ID</th><th>名称</th><th>绑定客户端</th><th>归属用户</th><th>过期时间</th><th>状态</th><th>操作</th></tr></thead>
            <tbody>
              {tokens.map((t) => (
                <tr key={t.id}>
                  <td className="mono">{t.id}</td>
                  <td>{t.name}</td>
                  <td className="mono">{t.client_id?.Valid ? `#${t.client_id.Int64} ${clients.find((c) => c.id === t.client_id?.Int64)?.name || ''}` : '任意'}</td>
                  <td className="mono">#{t.owner_user_id}</td>
                  <td className="mono">{t.expires_at?.Valid ? t.expires_at.Time.replace('T', ' ').slice(0, 19) : '永不过期'}</td>
                  <td><span className={`badge ${t.status === 'active' ? 'ok' : 'err'}`}>{t.status}</span></td>
                  <td>
                    <div className="row">
                      <button className="btn sm" onClick={() => openGrants(t)}>授权用户</button>
                      <button className="btn sm" onClick={() => openAcl(t)}>网段 ACL</button>
                      {canEdit && <button className="btn sm danger" onClick={() => {
                        if (confirm(`确认吊销 Token「${t.name}」？`)) run(() => api.revokeToken(t.id), 'Token 已吊销')
                      }}>吊销</button>}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {tokens.length === 0 && <div className="empty">暂无 Token</div>}
        </div>
      </div>

      {revealed && (
        <div className="modal-mask">
          <div className="modal">
            <h3>Token「{revealed.name}」已创建</h3>
            <div className="alert warn">此明文仅展示一次，请立即保存到访问端配置中。</div>
            <input className="mono" readOnly value={revealed.token} onFocus={(e) => e.target.select()} />
            <div className="actions">
              <button className="btn" onClick={() => { navigator.clipboard?.writeText(revealed.token); notify('已复制') }}>复制</button>
              <button className="btn primary" onClick={() => setRevealed(null)}>我已保存</button>
            </div>
          </div>
        </div>
      )}

      {showAdd && (
        <div className="modal-mask" onClick={() => setShowAdd(false)}>
          <form className="modal" onClick={(e) => e.stopPropagation()} onSubmit={createAndReveal}>
            <h3>创建 Token</h3>
            <div className="field" style={{ marginBottom: 12 }}>
              <label>名称</label>
              <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required />
            </div>
            <div className="field" style={{ marginBottom: 12 }}>
              <label>绑定客户端（可选）</label>
              <select value={form.client_id} onChange={(e) => setForm({ ...form, client_id: e.target.value })}>
                <option value="">不限制（按 token 授权用户匹配）</option>
                {clients.map((c) => <option key={c.id} value={c.id}>#{c.id} {c.name}</option>)}
              </select>
            </div>
            <div className="field" style={{ marginBottom: 12 }}>
              <label>有效期（小时，留空为永不过期）</label>
              <input type="number" min="1" value={form.expires_hours} onChange={(e) => setForm({ ...form, expires_hours: e.target.value })} />
            </div>
            <div className="field">
              <label>额外授权用户（创建者自动拥有访问权）</label>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                {users.filter((u) => u.status === 'active').map((u) => (
                  <label key={u.id} style={{ fontWeight: 400, color: '#334155' }}>
                    <input type="checkbox" style={{ width: 'auto', marginRight: 8 }}
                      checked={form.grant_user_ids.includes(u.id)}
                      onChange={() => setForm((f) => ({
                        ...f, grant_user_ids: f.grant_user_ids.includes(u.id)
                          ? f.grant_user_ids.filter((x) => x !== u.id)
                          : [...f.grant_user_ids, u.id],
                      }))} />
                    {u.username} ({u.role})
                  </label>
                ))}
              </div>
            </div>
            <div className="actions">
              <button type="button" className="btn" onClick={() => setShowAdd(false)}>取消</button>
              <button type="submit" className="btn primary">创建</button>
            </div>
          </form>
        </div>
      )}

      {grantsFor !== null && (
        <div className="modal-mask" onClick={() => setGrantsFor(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h3>Token #{grantsFor} 授权用户</h3>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {users.map((u) => (
                <label key={u.id} style={{ fontWeight: 400 }}>
                  <input type="checkbox" style={{ width: 'auto', marginRight: 8 }} checked={grants.includes(u.id)}
                    disabled={!canEdit} onChange={() => toggleGrant(u.id)} />
                  {u.username} ({u.role})
                </label>
              ))}
            </div>
            <div className="actions">
              <button className="btn" onClick={() => setGrantsFor(null)}>关闭</button>
              {canEdit && <button className="btn primary" onClick={async () => {
                if (await run(() => api.setTokenGrants(grantsFor, grants), '授权已更新')) setGrantsFor(null)
              }}>保存</button>}
            </div>
          </div>
        </div>
      )}

      {aclFor !== null && (
        <div className="modal-mask" onClick={() => setAclFor(null)}>
          <div className="modal" style={{ width: 'min(720px, 100%)' }} onClick={(e) => e.stopPropagation()}>
            <h3>Token #{aclFor} 主机代理网段 ACL</h3>
            {aclClient === null ? (
              <div className="alert warn">该 Token 未绑定客户端，无法选择网段。请先创建并绑定具体客户端的 Token。</div>
            ) : (
              <>
                <p className="muted">仅可授权客户端 #{aclClient} 已声明的网段；端口策略将与该网段的端口策略取交集。</p>
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>网段</th><th>CIDR</th><th>端口策略</th><th>端口范围</th><th>操作</th></tr></thead>
                    <tbody>
                      {aclRules.map((r, i) => (
                        <tr key={i}>
                          <td className="mono">{aclRoutes.find((x) => x.id === r.client_route_id)?.name || `#${r.client_route_id}`}</td>
                          <td className="mono">{aclRoutes.find((x) => x.id === r.client_route_id)?.cidr || '—'}</td>
                          <td>
                            <select style={{ width: 100 }} disabled={!canEdit} value={r.port_policy}
                              onChange={(e) => setAclRules(aclRules.map((x, j) => j === i ? { ...x, port_policy: e.target.value as TokenRouteRule['port_policy'] } : x))}>
                              <option value="all">all</option><option value="allow">allow</option><option value="deny">deny</option>
                            </select>
                          </td>
                          <td><input disabled={!canEdit} value={r.ports} placeholder="如 22,80,8000-9000"
                            onChange={(e) => setAclRules(aclRules.map((x, j) => j === i ? { ...x, ports: e.target.value } : x))} /></td>
                          <td>{canEdit && <button className="btn sm danger" onClick={() => setAclRules(aclRules.filter((_, j) => j !== i))}>移除</button>}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                {canEdit && aclRoutes.length > 0 && (
                  <div className="row" style={{ marginTop: 12 }}>
                    <select style={{ width: 280 }} value="" onChange={(e) => {
                      const id = Number(e.target.value)
                      if (!id) return
                      if (aclRules.some((r) => r.client_route_id === id)) return
                      setAclRules([...aclRules, { client_route_id: id, port_policy: 'all', ports: '' }])
                    }}>
                      <option value="">+ 添加已声明网段...</option>
                      {aclRoutes.filter((r) => r.enabled && !aclRules.some((x) => x.client_route_id === r.id))
                        .map((r) => <option key={r.id} value={r.id}>#{r.id} {r.name} ({r.cidr})</option>)}
                    </select>
                  </div>
                )}
              </>
            )}
            <div className="actions">
              <button className="btn" onClick={() => setAclFor(null)}>关闭</button>
              {canEdit && aclClient !== null && <button className="btn primary" onClick={async () => {
                if (await run(() => api.setTokenRoutes(aclFor, aclRules), '网段 ACL 已保存，已推送给在线访问端')) setAclFor(null)
              }}>保存并推送</button>}
            </div>
          </div>
        </div>
      )}
    </>
  )
}
