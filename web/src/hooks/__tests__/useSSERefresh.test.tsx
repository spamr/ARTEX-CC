import { describe, it, expect, vi, beforeEach } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter, useLocation } from 'react-router-dom'
import type { ReactNode } from 'react'
import type { SSEEvent } from '../useSSE'

let handler: ((e: SSEEvent) => void) | undefined

vi.mock('../useSSE', () => ({
  useSSE: (_url: string, onEvent: (e: SSEEvent) => void) => {
    handler = onEvent
  },
}))

vi.mock('sonner', () => ({ toast: { warning: vi.fn(), info: vi.fn(), success: vi.fn(), error: vi.fn(), dismiss: vi.fn() } }))
const { toast } = await import('sonner')

const { useSSERefresh } = await import('../useSSERefresh')
const { useUnreadFindings, clearUnread } = await import('../useUnreadFindings')

const closeOverlays = () => {}

function setup() {
  const client = new QueryClient()
  const spy = vi.spyOn(client, 'invalidateQueries')
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>
      <MemoryRouter>{children}</MemoryRouter>
    </QueryClientProvider>
  )
  const hook = renderHook(
    () => {
      useSSERefresh(closeOverlays)
      return useLocation()
    },
    { wrapper },
  )
  const unread = renderHook(() => useUnreadFindings())
  const send = (type: string, data: unknown = null) => act(() => handler!({ type, data }))
  const invalidated = () => spy.mock.calls.map((c) => (c[0]!.queryKey as string[])[0])
  const location = () => hook.result.current.pathname + hook.result.current.search
  return { client, spy, send, invalidated, unread, location }
}

type ToastOptions = { description?: string; id?: string; duration?: number; action: { label: string; onClick: () => void } }

function lastToast(fn: unknown): [string, ToastOptions] {
  const calls = vi.mocked(fn as (m: string, o: ToastOptions) => void).mock.calls
  return calls[calls.length - 1] as [string, ToastOptions]
}

beforeEach(() => {
  handler = undefined
  clearUnread()
  vi.clearAllMocks()
})

describe('useSSERefresh', () => {
  it('refreshes broadly on unknown tool changes', () => {
    const { send, invalidated } = setup()
    send('refresh', { count: 1 })
    expect(invalidated()).toEqual(
      expect.arrayContaining(['assets', 'findings', 'graph', 'coverage', 'engagement']),
    )
  })

  it('refreshes the graph on graph changes', () => {
    const { send, invalidated } = setup()
    send('graph_changed', { count: 4 })
    expect(invalidated()).toContain('graph')
    expect(invalidated()).not.toContain('findings')
  })

  it('counts every finding in a coalesced event', () => {
    const { send, invalidated, unread } = setup()
    send('finding_added', { count: 3 })
    expect(invalidated()).toContain('findings')
    expect(unread.result.current).toBe(3)
  })

  it('does not count findings for other finding changes', () => {
    const { send, invalidated, unread } = setup()
    send('findings_changed', { count: 2 })
    expect(invalidated()).toContain('findings')
    expect(unread.result.current).toBe(0)
  })

  it('toasts released claims with a link to the conversation', () => {
    const { send, invalidated, location } = setup()
    send('claims_released', { holder: 'chat/abc', count: 2, reason: 'stuck', conversation_id: 'abc' })
    expect(invalidated()).toContain('graph')
    const [title, opts] = lastToast(toast.warning)
    expect(title).toBe('Released 2 intent claims held by chat/abc')
    expect(opts.description).toMatch(/stuck/)
    act(() => opts.action.onClick())
    expect(location()).toBe('/chat?c=abc')
  })

  it('links a session end release to the graph', () => {
    const { send, location } = setup()
    send('claims_released', { holder: 'h-0011aabbccdd', count: 1, reason: 'session_ended' })
    const [title, opts] = lastToast(toast.warning)
    expect(title).toBe('Released 1 intent claim held by h-0011aabbccdd')
    expect(opts.description).toBe('its MCP session ended')
    act(() => opts.action.onClick())
    expect(location()).toBe('/graph')
  })

  it('keeps an unowned change toast up and links to its intent', () => {
    const { send, invalidated, location } = setup()
    send('change_unowned_over_threshold', {
      change_id: 7,
      target: '192.0.2.5',
      resource: '/etc/sudoers',
      intent_id: 41,
      unowned: 'claim_lapsed',
      unowned_since: '2026-11-28T11:49:00Z',
      threshold_minutes: 10,
    })
    expect(invalidated()).toEqual(['engagement'])
    const [title, opts] = lastToast(toast.error)
    expect(title).toBe('Change #7 on 192.0.2.5 is unowned')
    expect(opts.description).toMatch(/over 10 minutes/)
    expect(opts.id).toBe('unowned-change-7')
    expect(opts.duration).toBe(Infinity)
    act(() => opts.action.onClick())
    expect(location()).toBe('/graph?focus=41')
  })

  it('dismisses an unowned change toast once the change is no longer over the threshold', async () => {
    const { client, send } = setup()
    const unowned = (id: number) => ({
      change_id: id,
      target: '192.0.2.5',
      resource: '/etc/sudoers',
      unowned: 'claim_lapsed',
      unowned_since: '2026-11-28T11:49:00Z',
      threshold_minutes: 10,
    })
    send('change_unowned_over_threshold', unowned(7))
    send('change_unowned_over_threshold', unowned(8))
    const fetchEngagement = (over: number[]) =>
      act(() =>
        client.fetchQuery({
          queryKey: ['engagement'],
          queryFn: async () => ({ unowned_target_changes: { count: over.length, change_ids: over, over_threshold: over, threshold_minutes: 10 } }),
          staleTime: 0,
        }),
      )

    await fetchEngagement([7, 8])
    expect(toast.dismiss).not.toHaveBeenCalled()
    await fetchEngagement([8])
    expect(toast.dismiss).toHaveBeenCalledTimes(1)
    expect(toast.dismiss).toHaveBeenCalledWith('unowned-change-7')
    await fetchEngagement([])
    expect(toast.dismiss).toHaveBeenLastCalledWith('unowned-change-8')
    expect(toast.dismiss).toHaveBeenCalledTimes(2)
  })

  it('refreshes the wrap-up state on wrap-up changes', () => {
    const { send, invalidated } = setup()
    send('wrapup_changed', { level: 'soft' })
    expect(invalidated()).toEqual(expect.arrayContaining(['wrapup', 'engagement']))
    expect(invalidated()).not.toContain('findings')
  })

  it('ignores unknown event types', () => {
    const { send, spy } = setup()
    send('something_else')
    expect(spy).not.toHaveBeenCalled()
  })
})
