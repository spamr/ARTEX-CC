import { describe, it, expect, vi, afterEach, beforeEach } from 'vitest'
import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const { ApprovalCard } = await import('../ApprovalCard')

afterEach(() => vi.unstubAllGlobals())

function renderCard(status: string, level: 'low' | 'high' = 'low', decidedBy = '') {
  const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input)
    if (init?.method === 'POST') return Promise.resolve(new Response(JSON.stringify({ id: 'a1', status: 'approved' }), { status: 200 }))
    if (url.startsWith('/api/approvals')) return Promise.resolve(new Response(JSON.stringify([{ id: 'a1', status, decided_by: decidedBy }]), { status: 200 }))
    return Promise.resolve(new Response('{}', { status: 200 }))
  })
  vi.stubGlobal('fetch', fetchMock)
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ApprovalCard
        approval={{
          id: 'a1',
          tool_name: 'Bash',
          input: { command: 'rm -rf ./loot' },
          rule: '"Require approval for high-risk shell commands"',
          risk: { score: 70, level, reasons: ['./clean\u202E.sh: destructive command'] },
          files: [{ path: '/ws/scan.sh', size: 8, sha256: 'ab12' }],
          files_notes: ['The command writes one of them.'],
          files_same_name: true,
        }}
      />
    </QueryClientProvider>,
  )
  const decisions = () =>
    fetchMock.mock.calls.filter(([u, i]) => String(u) === '/api/approvals/a1/decide' && i?.method === 'POST').map(([, i]) => JSON.parse(String(i?.body)))
  return { decisions }
}

async function button(name: string) {
  const el = await screen.findByRole('button', { name })
  await waitFor(() => expect(el).toBeEnabled())
  return el
}

describe('ApprovalCard', () => {
  it('shows the command and sends the decision', async () => {
    const { decisions } = renderCard('pending')
    expect(screen.getByText('rm -rf ./loot')).toBeInTheDocument()
    expect(screen.getByText('/ws/scan.sh')).toBeInTheDocument()
    expect(screen.getByText('./clean<U+202E>.sh: destructive command')).toBeInTheDocument()
    expect(screen.getByText('The command writes one of them.')).toBeInTheDocument()
    expect(screen.getByText(/Only one of them may run/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Approve' })).toBeDisabled()
    await userEvent.click(await button('Approve'))
    await waitFor(() => expect(decisions()).toEqual([{ action: 'approve' }]))
  })

  it('approves a high-risk call only after a second, separate click', async () => {
    const { decisions } = renderCard('pending', 'high')
    expect(screen.getByText('high risk')).toBeInTheDocument()
    await userEvent.click(await button('Approve...'))
    expect(screen.queryByRole('button', { name: 'Approve...' })).toBeNull()
    expect(decisions()).toEqual([])
    await userEvent.click(await button('Run this high-risk call'))
    await waitFor(() => expect(decisions()).toEqual([{ action: 'approve' }]))
  })

  it('denies a high-risk call at once', async () => {
    const { decisions } = renderCard('pending', 'high')
    await userEvent.click(await button('Deny'))
    await waitFor(() => expect(decisions()).toEqual([{ action: 'deny' }]))
  })

  it('shows the outcome once decided', async () => {
    renderCard('expired')
    expect(await screen.findByText('Expired')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Approve' })).toBeNull()
  })

  it.each([
    ['timeout', /^Nobody decided in time/],
    ['stopped', /^The conversation was stopped/],
    ['', /^ARTEX stopped waiting/],
  ])('says why an approval expired (%s)', async (decidedBy, text) => {
    renderCard('expired', 'low', decidedBy)
    expect(await screen.findByText(text)).toHaveTextContent(/did not run\.$/)
  })

  it.each([
    ['changed', 'Not run, file changed'],
    ['unchecked', 'Not run, files not checked'],
  ])('says when an approved call was refused (%s)', async (status, label) => {
    renderCard(status)
    expect(await screen.findByText(label)).toBeInTheDocument()
    expect(screen.getByText(/^You approved this call, but/)).toHaveTextContent(/did not run\.$/)
  })

  it('says when the outcome is unknown', async () => {
    renderCard('unknown')
    expect(await screen.findByText('Outcome unknown')).toBeInTheDocument()
  })
})

describe('ApprovalCard time left', () => {
  const START = Date.parse('2026-12-24T12:00:00Z')
  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(START)
  })
  afterEach(() => vi.useRealTimers())

  // Each tick is armed by a render, and act renders only when it returns.
  async function pass(ms: number) {
    const end = Date.now() + ms
    do await act(() => vi.advanceTimersByTimeAsync(Math.min(100, end - Date.now())))
    while (Date.now() < end)
  }

  // A server whose wait ends after waitMs and that marks the approval expired lateMs later.
  async function renderWaiting(waitMs: number, { lateMs = 0, expiresAt = new Date(START + waitMs).toISOString() } = {}) {
    const fetchMock = vi.fn(async () => {
      const left = START + waitMs - Date.now()
      const approval = { id: 'a1', expires_at: expiresAt }
      return new Response(JSON.stringify([left > -lateMs ? { ...approval, status: 'pending', expires_in_ms: Math.max(0, left) } : { ...approval, status: 'expired' }]))
    })
    vi.stubGlobal('fetch', fetchMock)
    render(
      <QueryClientProvider client={new QueryClient()}>
        <ApprovalCard approval={{ id: 'a1', tool_name: 'Bash', input: { command: 'id' }, rule: 'r' }} time={new Date(START).toISOString()} />
      </QueryClientProvider>,
    )
    await pass(0)
    return fetchMock
  }

  it('counts down while the call waits', async () => {
    await renderWaiting(300_000)
    expect(screen.getByRole('timer')).toHaveTextContent('5m 0s left')
    await pass(10_100)
    expect(screen.getByRole('timer')).toHaveTextContent('4m 50s left')
    expect(screen.queryByText(/^Waiting/)).toBeNull()
  })

  it('ignores how far the browser clock is from the server clock', async () => {
    await renderWaiting(300_000, { expiresAt: '2026-12-24T09:05:00Z' })
    expect(screen.getByRole('timer')).toHaveTextContent('5m 0s left')
  })

  it('says so in words when little is left, and announces it only once', async () => {
    await renderWaiting(62_000)
    const status = screen.getByRole('status')
    expect(status).toBeEmptyDOMElement()
    await pass(3_100)
    expect(screen.getByRole('timer')).toHaveTextContent('Only 59s left')
    expect(status).toHaveTextContent('Less than a minute left to decide on the Bash call.')

    const live = [status, screen.getByRole('alert')]
    const changes = vi.fn()
    const observer = new MutationObserver(changes)
    for (const el of live) observer.observe(el, { childList: true, characterData: true, subtree: true })
    await pass(20_000)
    observer.disconnect()
    expect(screen.getByRole('timer')).toHaveTextContent('Only 39s left')
    expect(changes).not.toHaveBeenCalled()
    for (const el of live) expect(el).not.toContainElement(screen.getByRole('timer'))
  })

  it('asks the server for the outcome as soon as time runs out', async () => {
    const fetchMock = await renderWaiting(20_000)
    await pass(20_500)
    expect(screen.getByText('Expired')).toBeInTheDocument()
    expect(screen.queryByRole('timer')).toBeNull()
    const calls = fetchMock.mock.calls.length
    await pass(30_000)
    expect(fetchMock.mock.calls.length).toBe(calls)
  })

  it('does not claim an outcome the server has not confirmed', async () => {
    await renderWaiting(20_000, { lateMs: 5_000 })
    await pass(20_000)
    for (let i = 0; i < 20; i++) {
      await pass(100)
      expect(screen.getByRole('timer')).toHaveTextContent('Time is up, checking...')
    }
    expect(screen.queryByText('Expired')).toBeNull()
    expect(screen.getByRole('button', { name: 'Deny' })).toBeEnabled()
    await pass(4_500)
    expect(screen.getByText('Expired')).toBeInTheDocument()
  })

  it('shows how long a call without a deadline has waited', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify([{ id: 'a1', status: 'pending' }]))))
    render(
      <QueryClientProvider client={new QueryClient()}>
        <ApprovalCard approval={{ id: 'a1', tool_name: 'Bash', rule: 'r' }} time={new Date(START - 90_000).toISOString()} />
      </QueryClientProvider>,
    )
    await pass(0)
    expect(screen.getByText('Waiting 1m 30s')).toBeInTheDocument()
    expect(screen.queryByRole('timer')).toBeNull()
  })
})
