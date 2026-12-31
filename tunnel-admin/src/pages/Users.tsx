import { useEffect, useState } from 'react'
import { api, type User } from '../api'
import type { PageProps } from '../App'

export default function Users({ canEdit, notify }: PageProps) {
  const [users, setUsers] = useState<User[]>([])
  const [query, setQuery] = useState('')
  const [showAdd, setShowAdd] = useState(false)
  const [form, setForm] = useState({ username: '', password: '', role: 'user' })
  const [editing, setEditing] = useState<User | null>(null)
  const [editForm, setEditForm] = useState({ role: 'user', status: 'active' })
  const [resetTarget, setResetTarget] = useState<User | null>(null)
  const [resetPwd, setResetPwd] = useState('')
  const [resetPwd2, setResetPwd2] = useState('')
  const [resetErr, setResetErr] = useState('')

  const load = () => api.users().then(setUsers).catch((e) => notify((e as Error).message, true))
  useEffect(() => { load() }, [notify])

  const run = async (fn: () => Promise<unknown>, msg: string) => {
    try { await fn(); notify(msg); load() } catch (e) { notify((e as Error).message, true) }
  }

  const add = async (e: React.FormEvent) => {
    e.preventDefault()
    await run(
      () => api.createUser({ username: form.username.trim(), password: form.password, role: form.role }),
      '用户已创建',
    )
    setForm({ username: '', password: '', role: 'user' })
    setShowAdd(false)
  }

  const openEdit = (u: User) => {
    setEditing(u)
    setEditForm({ role: u.role, status: u.status })
  }

  const saveEdit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!editing) return
    try {
      await api.updateUser(editing.id, { role: editForm.role, status: editForm.status })
      notify('用户已更新')
      setEditing(null)
      load()
    } catch (err) {
      notify((err as Error).message, true)
    }
  }

  const openReset = (u: User) => {
    setResetTarget(u)
    setResetPwd('')
    setResetPwd2('')
    setResetErr('')
  }

  const saveReset = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!resetTarget) return
    if (resetPwd.length < 8) { setResetErr('新密码至少 8 位'); return }
    if (resetPwd !== resetPwd2) { setResetErr('两次输入的密码不一致'); return }
    try {
      await api.updateUser(resetTarget.id, { password: resetPwd })
      notify(`用户 ${resetTarget.username} 的密码已重置`)
      setResetTarget(null)
    } catch (err) {
      setResetErr((err as Error).message)
    }
  }

  const q = query.trim().toLowerCase()
  const filtered = users.filter((u) =>
    !q || u.username.toLowerCase().includes(q) || u.role.toLowerCase().includes(q),
  )

  return (
    <div className="card">
      <div className="card-head">
        <div>
          <h3>用户账号</h3>
          <div className="muted" style={{ fontSize: 12 }}>管理控制台与隧道登录账号；角色决定管理权限，停用后无法登录。</div>
        </div>
        <div className="row">
          <input className="search-input" placeholder="搜索用户名 / 角色" value={query}
            onChange={(e) => setQuery(e.target.value)} />
          {canEdit && <button className="btn primary" onClick={() => setShowAdd(true)}>新建用户</button>}
        </div>
      </div>
      <div className="alert info">
        角色说明：<code>admin</code> / <code>operator</code> 拥有管理操作权限，<code>user</code> 仅可只读查看；停用状态会阻止该用户登录管理页与建立隧道。
      </div>
      <div className="table-wrap">
        <table className="users-table resp">
          <thead><tr><th>ID</th><th>用户名</th><th>角色</th><th>状态</th><th>创建时间</th>{canEdit && <th>操作</th>}</tr></thead>
          <tbody>
            {filtered.map((u) => (
              <tr key={u.id}>
                <td className="mono" data-label="ID">{u.id}</td>
                <td data-label="用户名">{u.username}</td>
                <td data-label="角色"><span className="badge info">{u.role}</span></td>
                <td data-label="状态"><span className={`badge ${u.status === 'active' ? 'ok' : 'err'}`}>{u.status}</span></td>
                <td className="mono" data-label="创建时间">{u.created_at.replace('T', ' ').slice(0, 19)}</td>
                {canEdit && <td data-label="操作">
                  <div className="row">
                    <button className="btn sm" onClick={() => openEdit(u)}>编辑</button>
                    <button className="btn sm" onClick={() => openReset(u)}>重置密码</button>
                    <button className="btn sm danger" onClick={() => {
                      if (confirm(`确认删除用户 ${u.username}？`)) run(() => api.deleteUser(u.id), '用户已删除')
                    }}>删除</button>
                  </div>
                </td>}
              </tr>
            ))}
          </tbody>
        </table>
        {filtered.length === 0 && <div className="empty">{users.length === 0 ? '暂无用户' : '没有匹配的用户'}</div>}
      </div>

      {showAdd && (
        <div className="modal-mask" onClick={() => setShowAdd(false)}>
          <form className="modal" onClick={(e) => e.stopPropagation()} onSubmit={add}>
            <h3>新建用户</h3>
            <div className="field" style={{ marginBottom: 12 }}>
              <label>用户名</label>
              <input value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} required />
            </div>
            <div className="field" style={{ marginBottom: 12 }}>
              <label>初始密码（至少 8 位）</label>
              <input type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })}
                minLength={8} required />
            </div>
            <div className="field">
              <label>角色</label>
              <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
                <option value="user">user（只读访问）</option>
                <option value="operator">operator（管理操作）</option>
                <option value="admin">admin（管理员）</option>
              </select>
            </div>
            <div className="actions">
              <button type="button" className="btn" onClick={() => setShowAdd(false)}>取消</button>
              <button type="submit" className="btn primary">创建</button>
            </div>
          </form>
        </div>
      )}

      {editing && (
        <div className="modal-mask" onClick={() => setEditing(null)}>
          <form className="modal" onClick={(e) => e.stopPropagation()} onSubmit={saveEdit}>
            <h3>编辑用户：{editing.username}</h3>
            <div className="field" style={{ marginBottom: 12 }}>
              <label>角色</label>
              <select value={editForm.role} onChange={(e) => setEditForm({ ...editForm, role: e.target.value })}>
                <option value="user">user（只读访问）</option>
                <option value="operator">operator（管理操作）</option>
                <option value="admin">admin（管理员）</option>
              </select>
            </div>
            <div className="field" style={{ marginBottom: 12 }}>
              <label>状态</label>
              <select value={editForm.status} onChange={(e) => setEditForm({ ...editForm, status: e.target.value })}>
                <option value="active">active（启用）</option>
                <option value="disabled">disabled（停用）</option>
              </select>
            </div>
            <div className="actions">
              <button type="button" className="btn" onClick={() => setEditing(null)}>取消</button>
              <button type="submit" className="btn primary">保存</button>
            </div>
          </form>
        </div>
      )}

      {resetTarget && (
        <div className="modal-mask" onClick={() => setResetTarget(null)}>
          <form className="modal" onClick={(e) => e.stopPropagation()} onSubmit={saveReset}>
            <h3>重置密码：{resetTarget.username}</h3>
            {resetErr && <div className="alert err">{resetErr}</div>}
            <div className="field" style={{ marginBottom: 12 }}>
              <label>新密码（至少 8 位）</label>
              <input type="password" value={resetPwd} onChange={(e) => setResetPwd(e.target.value)}
                minLength={8} required autoFocus />
            </div>
            <div className="field">
              <label>确认新密码</label>
              <input type="password" value={resetPwd2} onChange={(e) => setResetPwd2(e.target.value)}
                minLength={8} required />
            </div>
            <div className="actions">
              <button type="button" className="btn" onClick={() => setResetTarget(null)}>取消</button>
              <button type="submit" className="btn primary">确认重置</button>
            </div>
          </form>
        </div>
      )}
    </div>
  )
}
