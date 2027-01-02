export type RuleScope = 'tool_name' | 'input' | 'risk' | 'signal'
export type RuleAction = 'allow' | 'ask' | 'deny'
export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'expired' | 'unknown' | 'changed' | 'unchecked'

export interface RiskReport {
  score: number
  level: 'low' | 'medium' | 'high'
  reasons?: string[]
}

export interface InterceptRule {
  id: string
  pattern: string
  scope: RuleScope
  action: RuleAction
  description: string
  enabled: boolean
  created_at: string
}

export type RuleInput = Partial<Pick<InterceptRule, 'pattern' | 'scope' | 'action' | 'description' | 'enabled'>>

export interface ApprovalFile {
  path: string
  size?: number
  sha256?: string
  note?: string
}

export interface ApprovalFileText {
  path: string
  text: string
  truncated: boolean
}

export interface Approval {
  id: string
  conversation_id: string
  tool_name: string
  tool_input: Record<string, unknown> | null
  rule_id: string
  risk?: RiskReport
  // Where a shell command runs.
  dir?: string
  files?: ApprovalFile[]
  // Why the files listed may not be the ones that run.
  files_notes?: string[]
  // Programs of the command that run a script ARTEX does not read.
  files_unread?: string[]
  files_same_name?: boolean
  status: ApprovalStatus
  decided_by: string
  decided_at: string
  created_at: string
  expires_at?: string
  expires_in_ms?: number
  // When the wait ends by this browser's clock.
  deadline?: number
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

function jsonInit(method: string, body: unknown): RequestInit {
  return { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
}

export async function getInterceptRules() {
  return (await request<InterceptRule[] | null>('/api/intercept/rules')) ?? []
}

export function createInterceptRule(input: RuleInput) {
  return request<InterceptRule>('/api/intercept/rules', jsonInit('POST', input))
}

export function updateInterceptRule(id: string, input: RuleInput) {
  return request<InterceptRule>(`/api/intercept/rules/${encodeURIComponent(id)}`, jsonInit('PATCH', input))
}

export function deleteInterceptRule(id: string) {
  return request<void>(`/api/intercept/rules/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

export async function getApprovals(status?: ApprovalStatus) {
  const qs = status ? `?status=${status}` : ''
  const list = (await request<Approval[] | null>(`/api/approvals${qs}`)) ?? []
  const now = Date.now()
  return list.map(a => (a.expires_in_ms === undefined ? a : { ...a, deadline: now + a.expires_in_ms }))
}

export async function getApprovalCount() {
  return (await request<{ pending: number }>('/api/approvals/count')).pending
}

// Polls every `every` ms, or sooner to ask for the outcome as soon as a wait ends.
export function approvalPollInterval(list: Approval[] | undefined, every: number) {
  const now = Date.now()
  const next = Math.min(...(list ?? []).filter(a => a.status === 'pending').map(a => (a.deadline ?? Infinity) - now + 200))
  return Math.min(every, Math.max(1000, next))
}

export function getApprovalFiles(id: string) {
  return request<ApprovalFileText[]>(`/api/approvals/${encodeURIComponent(id)}/files`)
}

export function decideApproval(id: string, action: 'approve' | 'deny') {
  return request<Approval>(`/api/approvals/${encodeURIComponent(id)}/decide`, jsonInit('POST', { action }))
}
