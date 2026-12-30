export type ScopeTable = 'task' | 'company'

export interface ScopeEntry {
  id: number
  table: ScopeTable
  kind: string
  value: string
  company?: string
  source?: string
  reason?: string
  pending: boolean
  // A pending company line that approving the company's own entry enforces.
  with_company?: boolean
  auto_approved?: boolean
  ignored?: string
  created_at: string
}

export const SCOPE_KINDS = ['root_domain', 'subdomain', 'ip', 'cidr', 'company', 'icp', 'keyword'] as const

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
  return (await res.json()) as T
}

export async function getScope() {
  return (await request<{ entries: ScopeEntry[] | null }>('/api/scope')).entries ?? []
}

// The engagement tool calls work on, when it is not the one this server started with.
export interface ActiveEngagement {
  id: number
  exploration_id: number
  goal: string
  served: number
}

export async function getActiveEngagement() {
  return (await request<{ active?: ActiveEngagement }>('/api/scope')).active ?? null
}

export function addScope(input: { kind: string; value: string; reason: string }) {
  return request<{ ok: boolean }>('/api/scope', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  })
}

export function approveScope(e: Pick<ScopeEntry, 'table' | 'id'>) {
  return request<{ ok: boolean }>(`/api/scope/${e.table}/${e.id}/approve`, { method: 'POST' })
}

export function deleteScope(e: Pick<ScopeEntry, 'table' | 'id'>) {
  return request<{ ok: boolean }>(`/api/scope/${e.table}/${e.id}`, { method: 'DELETE' })
}
