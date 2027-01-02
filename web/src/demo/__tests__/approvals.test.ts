import { afterEach, expect, it, vi } from 'vitest'
import { getApprovalCount, getApprovals } from '../../lib/api/intercept'
import { installDemoTransport } from '../transport'

const realFetch = window.fetch
const realEventSource = window.EventSource

afterEach(() => {
  vi.useRealTimers()
  window.fetch = realFetch
  window.EventSource = realEventSource
})

it('always has a pending approval with time left, however long the demo stays open', async () => {
  installDemoTransport()
  const opened = Date.now()
  vi.useFakeTimers()
  for (const minutes of [0, 30, 59, 61, 60 * 24 * 30]) {
    const now = opened + minutes * 60_000
    vi.setSystemTime(now)
    const [approval] = await getApprovals()
    expect(approval.status).toBe('pending')
    expect(await getApprovalCount()).toBe(1)
    expect(Date.parse(approval.created_at)).toBeLessThanOrEqual(now)
    expect(approval.expires_in_ms).toBeGreaterThan(0)
    expect(approval.expires_in_ms).toBeLessThanOrEqual(3_600_000)
    expect(approval.deadline).toBe(now + approval.expires_in_ms!)
  }
})
