import { describe, it, expect, vi, afterEach, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ClaudeAccount, ClaudeLoginInfo, HostClaudeStatus } from '../../lib/api/accounts'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const { default: ClaudeAccountsTab } = await import('../ClaudeAccountsTab')

const accounts: ClaudeAccount[] = [
  {
    id: 'work',
    label: 'Work Max',
    kind: 'login',
    logged_in: true,
    auth_method: 'claude.ai',
    email: 'op@example.com',
    subscription_type: 'max',
    created_at: '2026-12-01T00:00:00Z',
    checked_at: '2026-12-01T00:00:00Z',
  },
  {
    id: 'console',
    label: 'Console',
    kind: 'api_key',
    logged_in: true,
    auth_method: 'api_key',
    key_encrypted: false,
    created_at: '2026-12-02T00:00:00Z',
    checked_at: '2026-12-02T00:00:00Z',
  },
]

const signedOutHost: HostClaudeStatus = { state: 'signed_out', checked_at: '2026-12-01T00:00:00Z' }

function stubFetch(host = signedOutHost, login: ClaudeLoginInfo = { mode: 'local', login: {} }) {
  const state = { login }
  const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input)
    const method = init?.method ?? 'GET'
    if (url === '/api/claude/login' && method === 'POST') {
      state.login.login = { id: 'l1', state: 'succeeded', label: 'Claude', account: { ...accounts[0], id: 'claude', label: 'Claude' } }
      return Promise.resolve(new Response(JSON.stringify({ id: 'l1', state: 'starting', label: 'Claude' }), { status: 201 }))
    }
    if (url === '/api/claude/login') return Promise.resolve(new Response(JSON.stringify(state.login)))
    if (url === '/api/claude/accounts/host') return Promise.resolve(new Response(JSON.stringify(host)))
    if (url === '/api/claude/accounts/host/refresh') {
      return Promise.resolve(new Response(JSON.stringify({ ...host, state: 'signed_in', auth_method: 'claude.ai', reason: undefined })))
    }
    if (url === '/api/llm/settings') return Promise.resolve(new Response(JSON.stringify({ backend: 'claude', default_account: '', max_turns: 50 })))
    if (url === '/api/system') return Promise.resolve(new Response(JSON.stringify({ data_dir: '/srv/pentest' })))
    if (url === '/api/claude/accounts' && method === 'POST') {
      return Promise.resolve(new Response(JSON.stringify({ ...accounts[1], id: 'new', label: 'New' }), { status: 201 }))
    }
    if (method === 'DELETE') return Promise.resolve(new Response(null, { status: 204 }))
    return Promise.resolve(new Response(JSON.stringify({ accounts, encrypted: false })))
  })
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}

function Location() {
  const { pathname, search } = useLocation()
  return <output aria-label="location">{pathname + search}</output>
}

function renderTab(path = '/settings?tab=accounts') {
  return render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter initialEntries={[path]}>
        <main>
          <ClaudeAccountsTab />
        </main>
        <Location />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

class NoResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

beforeEach(() => {
  vi.stubGlobal('ResizeObserver', NoResizeObserver)
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('ClaudeAccountsTab', () => {
  it('lists the host login and each account with its status', async () => {
    stubFetch()
    renderTab()
    const work = (await screen.findByText('Work Max')).closest('li')!
    expect(within(work).getByText(/claude\.ai · max · op@example\.com/)).toBeInTheDocument()
    const consoleRow = screen.getByText('Console').closest('li')!
    expect(within(consoleRow).getByText('Key in plaintext')).toBeInTheDocument()
    expect(screen.getByText('Host login')).toBeInTheDocument()
    expect(await screen.findByText(/claude-account add "Work" --data \/srv\/pentest/)).toBeInTheDocument()
    expect(screen.getByText('docker compose exec -it artex artex-cc claude-account add "Work" --data /app/data')).toBeInTheDocument()
    expect(screen.getByText(/docker compose exec -it claude-login artex-cc claude-account add "Work" --callback-relay/)).toBeInTheDocument()
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeInTheDocument()
  })

  it.each([
    [{ data_dir: '/srv/my data' }, 200, "'/srv/my data'"],
    [{ error: 'unavailable' }, 500, 'DATA_DIR'],
  ])('gives the terminal command a data directory that cannot be misread (%j)', async (body, status, argument) => {
    const fetchMock = stubFetch()
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) =>
      String(input) === '/api/system' ? Promise.resolve(new Response(JSON.stringify(body), { status })) : fetchMock(input, init),
    )
    renderTab()
    expect(await screen.findByText(`artex-cc claude-account add "Work" --data ${argument}`)).toBeInTheDocument()
  })

  it('posts a new API key once and clears the field', async () => {
    const fetchMock = stubFetch()
    renderTab()
    const key = screen.getByLabelText('Console API key') as HTMLInputElement
    expect(key.type).toBe('password')
    await userEvent.type(screen.getByLabelText('Label', { selector: '#account-label' }), 'New')
    await userEvent.type(key, 'sk-ant-api03-test')
    await userEvent.click(screen.getByRole('button', { name: 'Add API key account' }))
    await waitFor(() => expect(key.value).toBe(''))
    const post = fetchMock.mock.calls.find(([, init]) => init?.method === 'POST')!
    expect(JSON.parse(post[1]!.body as string)).toEqual({ label: 'New', api_key: 'sk-ant-api03-test' })
  })

  it('asks before removing an account', async () => {
    const fetchMock = stubFetch()
    renderTab()
    await userEvent.click(await screen.findByRole('button', { name: 'Remove Work Max' }))
    expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'DELETE')).toBe(false)
    await userEvent.click(screen.getByRole('button', { name: 'Remove' }))
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(([url, init]) => url === '/api/claude/accounts/work' && init?.method === 'DELETE')).toBe(true),
    )
  })

  it('shows the host login status and checks it again', async () => {
    stubFetch()
    renderTab()
    const row = (await screen.findByText('Host login')).closest('li')!
    expect(await within(row).findByText(/Not signed in/)).toBeInTheDocument()
    expect(await within(row).findByText('Default')).toBeInTheDocument()
    await userEvent.click(within(row).getByRole('button', { name: 'Check Host login' }))
    expect(await within(row).findByText(/^claude\.ai/)).toBeInTheDocument()
  })

  it.each([
    [{ state: 'unknown', reason: 'no_binary' }, /claude command was not found/],
    [{ state: 'unknown', reason: 'check_failed' }, /Could not check/],
    [{ state: 'unknown', reason: 'environment' }, /not certain/],
    [{ state: 'signed_in', auth_method: 'third_party', api_provider: 'bedrock' }, /bedrock/],
  ] as const)('describes the host status %o', async (status, text) => {
    stubFetch({ ...status, checked_at: '2026-12-01T00:00:00Z' })
    renderTab()
    expect(await screen.findByText(text)).toBeInTheDocument()
  })

  it('changes the default account only when asked', async () => {
    const fetchMock = stubFetch()
    renderTab()
    const row = (await screen.findByText('Work Max')).closest('li')!
    await userEvent.click(await within(row).findByRole('button', { name: 'Use for new conversations' }))
    await waitFor(() => expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'PUT')).toBe(true))
    const put = fetchMock.mock.calls.find(([, init]) => init?.method === 'PUT')!
    expect(JSON.parse(put[1]!.body as string)).toEqual({ backend: 'claude', default_account: 'work', max_turns: 50 })
  })

  it('takes a sign-in begun from chat back there on the new account', async () => {
    const fetchMock = stubFetch()
    vi.spyOn(window, 'open').mockReturnValue(null)
    renderTab('/settings?tab=accounts&signin=1&from=chat')
    const label = await screen.findByLabelText('Label', { selector: '#login-label' })
    await waitFor(() => expect(label).toHaveFocus())
    expect(label).toHaveValue('Claude')
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    await waitFor(() => expect(screen.getByLabelText('location')).toHaveTextContent('/chat?account=claude'), { timeout: 3000 })
    expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'PUT')).toBe(false)
  })

  it('moves an unstarted conversation to the new account', async () => {
    const fetchMock = stubFetch()
    vi.spyOn(window, 'open').mockReturnValue(null)
    renderTab('/settings?tab=accounts&signin=1&from=chat&c=c1')
    await waitFor(() => expect(screen.getByLabelText('Label', { selector: '#login-label' })).toHaveValue('Claude'))
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    await waitFor(() => expect(screen.getByLabelText('location')).toHaveTextContent('/chat?c=c1'), { timeout: 3000 })
    const patch = fetchMock.mock.calls.find(([, init]) => init?.method === 'PATCH')!
    expect(String(patch[0])).toMatch(/\/api\/conversations\/c1$/)
    expect(JSON.parse(patch[1]!.body as string)).toEqual({ account_id: 'claude' })
  })

  it.each([
    ['not at all when the card is in view', { top: 440, bottom: 770 }, 0],
    ['until the end of the card is in view', { top: 570, bottom: 1040 }, 156],
    ['to the start of a card taller than the page', { top: 570, bottom: 1600 }, 506],
  ])('a sign-in link scrolls %s', async (_, card, scrolled) => {
    stubFetch(signedOutHost, { mode: 'sidecar', error: 'not reachable', login: {} })
    vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (this: Element) {
      return (this.tagName === 'MAIN' ? { top: 48, bottom: 900 } : card) as DOMRect
    })
    renderTab('/settings?tab=accounts&signin=1')
    const text = await screen.findByText('COMPOSE_PROFILES=login', { selector: 'pre' })
    await waitFor(() => expect(text.closest('[data-slot=card]')).toHaveFocus())
    expect(screen.getByRole('main').scrollTop).toBe(scrolled)
  })

  it('does not act again on a sign-in that ended earlier', async () => {
    stubFetch(signedOutHost, { mode: 'local', login: { id: 'l0', state: 'succeeded', label: 'Old', account: accounts[0] } })
    renderTab('/settings?tab=accounts&signin=1&from=chat')
    await waitFor(() => expect(screen.getByLabelText('Label', { selector: '#login-label' })).toHaveFocus())
    expect(screen.getByLabelText('location')).toHaveTextContent('/settings?tab=accounts&signin=1&from=chat')
  })
})
