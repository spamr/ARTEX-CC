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

const allPorts = 'ssh -L 54545:127.0.0.1:54545 -L 54546:127.0.0.1:54546 -L 54547:127.0.0.1:54547 -L 54548:127.0.0.1:54548 -L 54549:127.0.0.1:54549 -L 54550:127.0.0.1:54550 -L 54551:127.0.0.1:54551 -L 54552:127.0.0.1:54552 -L 54553:127.0.0.1:54553 -L 54554:127.0.0.1:54554 USER@DOCKER_HOST'
const pasteInDocker = 'docker compose exec -it artex artex-cc claude-account add "Work" --data /app/data'
const pasteNative = 'artex-cc claude-account add "Work" --data /srv/pentest'

function openAt(hostname: string) {
  vi.stubGlobal('location', { hostname })
}

function renderCard(dataDir = '/srv/pentest') {
  const client = new QueryClient()
  const invalidate = vi.spyOn(client, 'invalidateQueries')
  render(
    <QueryClientProvider client={client}>
      <main>
        <ClaudeLoginCard dataDir={dataDir} />
      </main>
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

  it('gives the commands for another computer before a Docker sign-in starts', async () => {
    openAt('artex.example.com')
    stubLogin({ mode: 'sidecar', login: {} })
    renderCard()
    const paste = await screen.findByText(pasteInDocker)
    expect(paste.compareDocumentPosition(screen.getByText(allPorts)) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(screen.getByText(/works with 2\.1\.354/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'issue 618' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeInTheDocument()
    expect(document.body).not.toHaveTextContent('artex.example.com')
  })

  it('gives the terminal route to another computer while the claude-login service is off', async () => {
    openAt('artex.example.com')
    stubLogin({ mode: 'sidecar', error: 'the claude-login service is not reachable: dial tcp', login: {} })
    renderCard()
    expect(await screen.findByText(pasteInDocker)).toBeInTheDocument()
    expect(screen.getByText(/does not need the claude-login service/)).toBeInTheDocument()
    expect(screen.getByText('COMPOSE_PROFILES=login')).toBeInTheDocument()
    expect(screen.queryByText(allPorts)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Sign in' })).not.toBeInTheDocument()
  })

  it('gives the terminal route to another computer without Docker', async () => {
    openAt('artex.example.com')
    stubLogin({ mode: 'local', login: {} })
    renderCard()
    expect(await screen.findByText(pasteNative)).toBeInTheDocument()
    expect(screen.queryByText(/docker/i)).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'issue 618' })).not.toBeInTheDocument()
  })

  it('quotes the data directory in the terminal command', async () => {
    openAt('artex.example.com')
    stubLogin({ mode: 'local', login: {} })
    renderCard('/srv/my data')
    expect(await screen.findByText(`artex-cc claude-account add "Work" --data '/srv/my data'`)).toBeInTheDocument()
  })

  it.each([
    ['sidecar', 'USER@DOCKER_HOST'],
    ['local', 'USER@ARTEX_HOST'],
  ] as const)('gives another computer the port of a running %s sign-in', async (mode, host) => {
    openAt('artex.example.com')
    stubLogin({ mode, login: { id: 'l1', state: 'waiting', label: 'Team', url: authorize, callback_port: 54547, expires_at: expires } })
    renderCard()
    expect(await screen.findByText(`ssh -L 54547:127.0.0.1:54547 ${host}`)).toBeInTheDocument()
    expect(screen.queryByText(allPorts)).not.toBeInTheDocument()
  })

  it.each([
    ['back to its start when that is above the page', -300, 136],
    ['not at all when its start is in view', 200, 500],
  ])('a started sign-in scrolls the card %s', async (_, top, scrolled) => {
    openAt('artex.example.com')
    stubLogin({ mode: 'local', login: {} })
    vi.spyOn(window, 'open').mockReturnValue(null)
    renderCard()
    await userEvent.type(await screen.findByLabelText('Label'), 'Work')
    const main = screen.getByRole('main')
    main.scrollTop = 500
    vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (this: Element) {
      return { top: this === main ? 48 : top } as DOMRect
    })
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    await screen.findByRole('button', { name: 'Cancel' })
    expect(main.scrollTop).toBe(scrolled)
  })

  it.each([
    [{ id: 'l1', state: 'failed', label: 'Team', error: 'timed out' }, 'Sign-in for Team failed: timed out'],
    [{ id: 'l1', state: 'canceled', label: 'Team' }, 'Sign-in for Team was canceled.'],
  ] as [ClaudeLoginStatus, string][])('reports a sign-in that ended above the commands for another computer', async (login, text) => {
    openAt('artex.example.com')
    stubLogin({ mode: 'sidecar', login })
    renderCard()
    const result = await screen.findByText(text)
    expect(result.compareDocumentPosition(screen.getByText(allPorts)) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  it.each([
    [{ mode: 'sidecar', login: {} }, /browser on the\s+Docker host/],
    [{ mode: 'sidecar', error: 'not reachable', login: {} }, 'COMPOSE_PROFILES=login'],
    [{ mode: 'local', login: {} }, /machine that runs ARTEX/],
  ] as [ClaudeLoginInfo, string | RegExp][])('keeps the commands for another computer off localhost (%j)', async (info, text) => {
    stubLogin(info)
    renderCard()
    expect(await screen.findByText(text)).toBeInTheDocument()
    expect(screen.queryByText(/claude-account add/)).not.toBeInTheDocument()
    expect(screen.queryByText(/ssh -L 54545/)).not.toBeInTheDocument()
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
