export interface Envelope<T> {
  code: number
  message: string
  data: T
}

export interface User {
  id: number
  username: string
  role: 'admin' | 'operator' | 'user'
  status: 'active' | 'disabled'
  created_at: string
  updated_at: string
}

export interface Client {
  id: number
  user_id: number
  name: string
  os: string
  arch: string
  version: string
  token_id: { Int64: number; Valid: boolean } | null
  status: string
  last_seen: { Time: string; Valid: boolean } | null
  last_ip: string
  created_at: string
}

export interface Service {
  id: number
  client_id: number
  name: string
  protocol: string
  local_ip: string
  local_port: number
  public_port: { Int64: number; Valid: boolean } | null
  enabled: boolean
  allowed_cidrs?: string
  max_conn: { Int64: number; Valid: boolean } | null
  bandwidth_kbps: { Int64: number; Valid: boolean } | null
}

export interface Route {
  id: number
  client_id: number
  name: string
  cidr: string
  port_policy: 'all' | 'allow' | 'deny'
  ports: { String: string; Valid: boolean } | null
  enabled: boolean
}

export interface Token {
  id: number
  name: string
  secret_hash: string
  client_id: { Int64: number; Valid: boolean } | null
  owner_user_id: number
  expires_at: { Time: string; Valid: boolean } | null
  status: string
  created_at: string
}

export interface TokenRouteRule {
  client_route_id: number
  port_policy: 'all' | 'allow' | 'deny'
  ports: string
}

export interface AuditEntry {
  ts: string
  user_id: { Int64: number; Valid: boolean } | null
  client_id: { Int64: number; Valid: boolean } | null
  service_id: { Int64: number; Valid: boolean } | null
  visitor_session_id: { String: string; Valid: boolean } | null
  route_id: { Int64: number; Valid: boolean } | null
  access_mode: { String: string; Valid: boolean } | null
  request_id: { String: string; Valid: boolean } | null
  action: string
  src_ip: { String: string; Valid: boolean } | null
  src_port: { Int64: number; Valid: boolean } | null
  dst_ip: { String: string; Valid: boolean } | null
  dst_port: { Int64: number; Valid: boolean } | null
  protocol: { String: string; Valid: boolean } | null
  result: string
  reason: { String: string; Valid: boolean } | null
  bytes_in: number
  bytes_out: number
  duration_ms: number
}

export interface Overview {
  online_agents: number
  online_visitors: number
  active_streams: number
}

export class ApiError extends Error {
  constructor(public code: number, message: string) {
    super(message)
  }
}

const TOKEN_KEY = 'tf_admin_token'
const ROLE_KEY = 'tf_admin_role'
export const SESSION_EXPIRED_EVENT = 'tf:session-expired'
const API_BASE = (typeof __API_BASE__ !== 'undefined' ? __API_BASE__ : '').replace(/\/$/, '')

export function getToken(): string {
  return (localStorage.getItem(TOKEN_KEY) || '').trim()
}

export function getRole(): string {
  return localStorage.getItem(ROLE_KEY) || ''
}

export function setSession(token: string, role: string) {
  localStorage.setItem(TOKEN_KEY, token)
  localStorage.setItem(ROLE_KEY, role)
}

export function clearSession() {
  localStorage.removeItem(TOKEN_KEY)
  localStorage.removeItem(ROLE_KEY)
}

export function isAdmin(): boolean {
  const role = getRole()
  return role === 'admin' || role === 'operator'
}

export async function request<T>(
  method: string,
  path: string,
  body?: unknown,
): Promise<T> {
  const headers: Record<string, string> = {}
  const token = getToken()
  if (token) headers.Authorization = `Bearer ${token}`
  if (body !== undefined) headers['Content-Type'] = 'application/json'

  const url = `${API_BASE}${path}`
  let resp: Response
  try {
    resp = await fetch(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    })
  } catch {
    throw new ApiError(-1, '无法连接服务端，请检查地址与 TLS 证书')
  }
  let env: Envelope<T>
  try {
    env = (await resp.json()) as Envelope<T>
  } catch {
    throw new ApiError(-1, `服务端返回异常 (HTTP ${resp.status})`)
  }
  if (!resp.ok || env.code !== 0) {
    // 1001 = auth failed / expired. Do not clear an existing session on a
    // failed login attempt; only expire sessions for authenticated calls.
    if (env.code === 1001 && path !== '/api/v1/auth/login') {
      clearSession()
      window.dispatchEvent(new Event(SESSION_EXPIRED_EVENT))
      const tokenErr = /missing bearer token|jwt/i.test(env.message || '')
      throw new ApiError(env.code, tokenErr ? '登录已过期，请重新登录' : (env.message || '请求失败'))
    }
    throw new ApiError(env.code, env.message || '请求失败')
  }
  return env.data
}

export async function requestList<T>(method: string, path: string): Promise<T[]> {
  const data = await request<T[] | null>(method, path)
  return Array.isArray(data) ? data : []
}

export const api = {
  login: (username: string, password: string) =>
    request<{ access_token: string; role: string; expires_in: number }>(
      'POST',
      '/api/v1/auth/login',
      { username, password },
    ),
  overview: () => request<Overview>('GET', '/api/v1/stats/overview'),
  settings: () => request<Record<string, string>>('GET', '/api/v1/settings'),
  putSettings: (kv: Record<string, string>) =>
    request<null>('PUT', '/api/v1/settings', kv),
  users: () => requestList<User>('GET', '/api/v1/users'),
  createUser: (data: { username: string; password: string; role: string }) =>
    request<User>('POST', '/api/v1/users', data),
  updateUser: (id: number, data: { role?: string; status?: string; password?: string }) =>
    request<null>('PUT', `/api/v1/users/${id}`, data),
  deleteUser: (id: number) => request<null>('DELETE', `/api/v1/users/${id}`),
  clients: () => requestList<Client>('GET', '/api/v1/clients'),
  deleteClient: (id: number) => request<null>('DELETE', `/api/v1/clients/${id}`),
  disconnectClient: (id: number) =>
    request<null>('POST', `/api/v1/clients/${id}/disconnect`),
  clientServices: (id: number) =>
    requestList<Service>('GET', `/api/v1/clients/${id}/services`),
  clientRoutes: (id: number) =>
    requestList<Route>('GET', `/api/v1/clients/${id}/routes`),
  tokens: () => requestList<Token>('GET', '/api/v1/tokens'),
  createToken: (data: {
    name: string
    client_id?: number | null
    grant_user_ids?: number[]
    expires_in_seconds?: number
  }) =>
    request<{ id: number; name: string; token: string; client_id: unknown }>(
      'POST',
      '/api/v1/tokens',
      data,
    ),
  revokeToken: (id: number) => request<null>('DELETE', `/api/v1/tokens/${id}`),
  setTokenGrants: (id: number, user_ids: number[]) =>
    request<null>('PUT', `/api/v1/tokens/${id}/grants`, { user_ids }),
  getTokenRoutes: (id: number) =>
    requestList<TokenRouteRule>('GET', `/api/v1/tokens/${id}/routes`),
  setTokenRoutes: (id: number, rules: TokenRouteRule[]) =>
    request<null>('PUT', `/api/v1/tokens/${id}/routes`, { rules }),
  audit: (limit = 100) => requestList<AuditEntry>('GET', `/api/v1/audit?limit=${limit}`),
}
