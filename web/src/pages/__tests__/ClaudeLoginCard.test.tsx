import { describe, it, expect, vi, afterEach, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ClaudeLoginInfo, ClaudeLoginStatus } from '../../lib/api/accounts'

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))

const { default: ClaudeLoginCard } = await import('../ClaudeLoginCard')

const authorize = 'https://claude.com/cai/oauth/authorize?code=true&redirect_uri=http%3A%2F%2Flocalhost%3A54547%2Fcallback&state=s'
const expires = new Date(Date.now() + 5 * 60_000).toISOString()

function stubLogin(info: ClaudeLoginInfo) {
  const state = { info }
  const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input)
    const method = init?.method ?? 'GET'
    if (url === '/api/claude/login' && method === 'POST') {
      const body = JSON.parse(init!.body as string)
      const st: ClaudeLoginStatus = { id: 'l1', state: 'starting', label: body.label, method: body.method, expires_at: expires }
      state.info = { ...state.info, login: st }
      return Promise.resolve(new Response(JSON.stringify(st), { status: 201 }))
    }
    if (url === '/api/claude/login/l1/cancel') {
      state.info = { ...state.info, login: { ...state.info.login, state: 'canceled', url: undefined } }
      return Promise.resolve(new Response(JSON.stringify(state.info.login)))
    }
    return Promise.resolve(new Response(JSON.stringify(state.info)))
  })
  vi.stubGlobal('fetch', fetchMock)
  return { fetchMock, state }
}

function renderCard() {
  const client = new QueryClient()
  const invalidate = vi.spyOn(client, 'invalidateQueries')
  render(
    <QueryClientProvider client={client}>
      <ClaudeLoginCard />
    </QueryClientProvider>,
  )
  return { invalidate }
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
  toast.success.mockReset()
})

describe('ClaudeLoginCard', () => {
  it('opens a tab on click, points it at the sign-in page and refreshes accounts on success', async () => {
    const { fetchMock, state } = stubLogin({ mode: 'local', login: {} })
    const tab = { opener: {} as unknown, location: { href: 'about:blank' }, close: vi.fn() }
    const open = vi.spyOn(window, 'open').mockReturnValue(tab as unknown as Window)
    const { invalidate } = renderCard()

    expect(await screen.findByText(/on the\s+machine that runs ARTEX/)).toBeInTheDocument()
    await userEvent.type(screen.getByLabelText('Label'), 'Work Max')
    await userEvent.click(screen.getByLabelText('SSO'))
    await userEvent.type(screen.getByLabelText('Email (optional)'), 'op@example.com')
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))

    expect(open).toHaveBeenCalledWith('about:blank', '_blank')
    expect(tab.opener).toBeNull()
    const post = fetchMock.mock.calls.find(([, init]) => init?.method === 'POST')!
    expect(JSON.parse(post[1]!.body as string)).toEqual({ label: 'Work Max', method: 'sso', email: 'op@example.com' })

    state.info = { ...state.info, login: { ...state.info.login, state: 'waiting', url: authorize, callback_port: 54547 } }
    await waitFor(() => expect(tab.location.href).toBe(authorize), { timeout: 3000 })
    expect(screen.getByRole('link', { name: /Open the sign-in page/ })).toHaveAttribute('href', authorize)
    expect(screen.getByText(/ssh -L 54547:127\.0\.0\.1:54547 artex-host/)).toBeInTheDocument()

    state.info = {
      ...state.info,
      login: { ...state.info.login, state: 'succeeded', url: undefined, account: { id: 'work-max', label: 'Work Max', kind: 'login', logged_in: true, created_at: '' } },
    }
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith('Signed in: added Work Max'), { timeout: 3000 })
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ['claude-accounts'] })
  })

  it('keeps polling while the sign-in tab hides this one', async () => {
    const { state } = stubLogin({ mode: 'local', login: {} })
    const tab = { opener: {} as unknown, location: { href: 'about:blank' }, close: vi.fn() }
    vi.spyOn(window, 'open').mockReturnValue(tab as unknown as Window)
    renderCard()

    await userEvent.type(await screen.findByLabelText('Label'), 'Work Max')
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('hidden')

    state.info = { ...state.info, login: { ...state.info.login, state: 'waiting', url: authorize } }
    await waitFor(() => expect(tab.location.href).toBe(authorize), { timeout: 3000 })

    state.info = {
      ...state.info,
      login: { ...state.info.login, state: 'succeeded', url: undefined, account: { id: 'work-max', label: 'Work Max', kind: 'login', logged_in: true, created_at: '' } },
    }
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith('Signed in: added Work Max'), { timeout: 3000 })
  })

  it('shows the link when the tab is blocked, and cancels', async () => {
    const { fetchMock } = stubLogin({
      mode: 'sidecar',
      login: { id: 'l1', state: 'waiting', label: 'Team', url: authorize, callback_port: 54547, expires_at: expires },
    })
    renderCard()
    expect(await screen.findByRole('link', { name: /Open the sign-in page/ })).toHaveAttribute('href', authorize)
    expect(screen.getByText(/ssh -L 54547:127\.0\.0\.1:54547 docker-host/)).toBeInTheDocument()
    expect(screen.getByText(/left\./)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => url === '/api/claude/login/l1/cancel')).toBe(true))
    expect(await screen.findByText(/Sign-in for Team was canceled/)).toBeInTheDocument()
  })

  it('says how to turn on the claude-login service when it is not reachable', async () => {
    stubLogin({ mode: 'sidecar', error: 'the claude-login service is not reachable: dial tcp', login: {} })
    renderCard()
    expect(await screen.findByText('COMPOSE_PROFILES=login')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Sign in' })).not.toBeInTheDocument()
  })

  it('says when the platform cannot sign in from the web UI', async () => {
    stubLogin({ mode: 'unavailable', reason: 'unsupported', login: {} })
    renderCard()
    expect(await screen.findByText(/not available on this platform/)).toBeInTheDocument()
    expect(screen.queryByText('COMPOSE_PROFILES=login')).not.toBeInTheDocument()
  })

  it.each([
    'javascript:alert(1)//?redirect_uri=http://localhost:1/',
    'JAVASCRIPT:alert(1)',
    'data:text/html,x',
    'http://claude.ai/oauth/authorize',
    'https://claude.ai.evil.test/',
    'https://CLAUDE.AI.EVIL.TEST/',
    'https://claude.ai@evil.test/',
    'https://evil.test\\\\@claude.ai/',
    'https://claude.ai:8443/',
    '/settings',
  ])('neither opens nor links %s', async url => {
    const { state } = stubLogin({ mode: 'sidecar', login: {} })
    const tab = { opener: {} as unknown, location: { href: 'about:blank' }, close: vi.fn() }
    vi.spyOn(window, 'open').mockReturnValue(tab as unknown as Window)
    renderCard()
    await userEvent.type(await screen.findByLabelText('Label'), 'Work')
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    state.info = { ...state.info, login: { ...state.info.login, state: 'waiting', url } }
    expect(await screen.findByText(/not one of Anthropic's/, undefined, { timeout: 3000 })).toBeInTheDocument()
    expect(tab.location.href).toBe('about:blank')
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
  })
})
