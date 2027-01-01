import { quote } from '../curl'

export interface ClaudeAccount {
  id: string
  label: string
  kind: 'login' | 'api_key'
  logged_in: boolean
  auth_method?: string
  email?: string
  org_name?: string
  subscription_type?: string
  key_encrypted?: boolean
  status_error?: string
  created_at: string
  checked_at?: string
}

export interface ClaudeAccounts {
  accounts: ClaudeAccount[]
  encrypted: boolean
}

// The built-in account: the server's own Claude login and environment.
export const HOST_ACCOUNT = 'host'

export const claudeAccountsKey = ['claude-accounts'] as const
export const claudeHostKey = ['claude-host'] as const

export type SignInState = 'signed_in' | 'signed_out' | 'unknown'

// Signed in means claude has a credential, not that Anthropic accepts it.
export interface HostClaudeStatus {
  state: SignInState
  // Why the state is unknown: claude is not installed, its status check
  // failed, or the server's environment sets up a gateway or profile that
  // claude does not count as a login.
  reason?: 'no_binary' | 'check_failed' | 'environment'
  auth_method?: string
  api_provider?: string
  email?: string
  org_name?: string
  subscription_type?: string
  checked_at: string
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, init)
  if (!res.ok) {
    let message = `${res.status} ${res.statusText}`
    try {
      const body = await res.json()
      if (body?.error) message = body.error
    } catch {
      // keep the status text
    }
    throw new Error(message)
  }
  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

export function getClaudeAccounts() {
  return request<ClaudeAccounts>('/api/claude/accounts')
}

export function addAPIKeyAccount(label: string, apiKey: string) {
  return request<ClaudeAccount>('/api/claude/accounts', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ label, api_key: apiKey }),
  })
}

export function removeClaudeAccount(id: string) {
  return request<void>(`/api/claude/accounts/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

export function refreshClaudeAccount(id: string) {
  return request<ClaudeAccount>(`/api/claude/accounts/${encodeURIComponent(id)}/refresh`, { method: 'POST' })
}

export function getHostClaude() {
  return request<HostClaudeStatus>('/api/claude/accounts/host')
}

export function refreshHostClaude() {
  return request<HostClaudeStatus>('/api/claude/accounts/host/refresh', { method: 'POST' })
}

export type ClaudeLoginMethod = 'claudeai' | 'console' | 'sso'

export interface ClaudeLoginStatus {
  id?: string
  state?: 'starting' | 'waiting' | 'succeeded' | 'failed' | 'canceled'
  label?: string
  method?: ClaudeLoginMethod
  url?: string
  callback_port?: number
  account?: ClaudeAccount
  error?: string
  started_at?: string
  expires_at?: string
}

export interface ClaudeLoginInfo {
  // local: the server runs claude itself; sidecar: the Docker claude-login
  // service does; unavailable: the platform supports neither.
  mode: 'local' | 'sidecar' | 'unavailable'
  reason?: 'unsupported'
  error?: string
  login: ClaudeLoginStatus
}

export const claudeLoginKey = ['claude-login'] as const

// The ports the claude-login service publishes for claude's callback.
const callbackPorts = Array.from({ length: 10 }, (_, i) => 54545 + i)
export const CALLBACK_PORTS = `${callbackPorts[0]}-${callbackPorts[callbackPorts.length - 1]}`

export function sshForward(host: string, ports = callbackPorts) {
  return ['ssh', ...ports.map(p => `-L ${p}:127.0.0.1:${p}`), host].join(' ')
}

export const DOCKER_TERMINAL_SIGN_IN = 'docker compose exec -it artex artex-cc claude-account add "Work" --data /app/data'

// The terminal sign-in of a native install. dataDir is absolute; cmd does not
// know single quotes, so a Windows path gets double ones.
export function terminalSignIn(dataDir: string) {
  let dir = dataDir
  if (/^([a-z]:|\\)/i.test(dir)) dir = /\s/.test(dir) ? `"${dir}"` : dir
  else if (!/^[\w@%+:,./-]+$/.test(dir)) dir = quote(dir)
  return `artex-cc claude-account add "Work" --data ${dir}`
}

// Keep in step with claudeSignInHosts in api/claude_login.go.
const SIGN_IN_HOSTS = ['claude.com', 'claude.ai', 'platform.claude.com', 'console.anthropic.com', 'claude.fedstart.com']

// A sign-in address becomes the location of a tab this page opened, where a
// javascript: address would run as this page.
export function signInURL(raw: string | undefined): string | undefined {
  if (!raw || !URL.canParse(raw)) return undefined
  const u = new URL(raw)
  return u.protocol === 'https:' && !u.username && !u.password && SIGN_IN_HOSTS.includes(u.host) ? u.href : undefined
}

export function getClaudeLogin() {
  return request<ClaudeLoginInfo>('/api/claude/login')
}

export function startClaudeLogin(label: string, method: ClaudeLoginMethod, email: string) {
  return request<ClaudeLoginStatus>('/api/claude/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ label, method, email }),
  })
}

export function cancelClaudeLogin(id: string) {
  return request<ClaudeLoginStatus>(`/api/claude/login/${encodeURIComponent(id)}/cancel`, { method: 'POST' })
}

export function loginActive(s: ClaudeLoginStatus | undefined) {
  return s?.state === 'starting' || s?.state === 'waiting'
}

export function accountLabel(accounts: ClaudeAccount[] | undefined, id: string | undefined) {
  if (!id) return 'Host login'
  return accounts?.find(a => a.id === id)?.label ?? id
}

export function accountStatus(a: ClaudeAccount) {
  if (!a.checked_at) return 'Not checked'
  if (a.status_error) return a.status_error
  if (!a.logged_in) return 'Not signed in'
  return [a.auth_method, a.subscription_type, a.email, a.org_name].filter(Boolean).join(' · ')
}

export function accountState(a: ClaudeAccount): SignInState {
  if (!a.checked_at || a.status_error) return 'unknown'
  return a.logged_in ? 'signed_in' : 'signed_out'
}

export function hostStatusText(h: HostClaudeStatus) {
  if (h.state === 'signed_out') return 'Not signed in'
  if (h.state === 'signed_in') {
    const method = h.auth_method === 'third_party' ? h.api_provider : h.auth_method
    return [method, h.subscription_type, h.email, h.org_name].filter(Boolean).join(' · ') || 'Signed in'
  }
  switch (h.reason) {
    case 'no_binary':
      return 'The claude command was not found on the server'
    case 'environment':
      return 'claude reports no login, but the server environment sets a gateway, profile or key, so this is not certain'
    default:
      return 'Could not check: claude auth status failed'
  }
}

export function newAccountLabel(accounts: ClaudeAccount[]) {
  const taken = new Set(accounts.map(a => a.label.toLowerCase()))
  let label = 'Claude'
  for (let n = 2; taken.has(label.toLowerCase()); n++) label = `Claude ${n}`
  return label
}

export const accountsPath = '/settings?tab=accounts'

// The Claude accounts tab with the sign-in form ready. From chat, a finished
// sign-in returns there, switching conversation to the new account when given.
export function signInPath(from?: 'chat', conversation?: string) {
  const params = new URLSearchParams({ tab: 'accounts', signin: '1' })
  if (from) params.set('from', from)
  if (conversation) params.set('c', conversation)
  return `/settings?${params}`
}
