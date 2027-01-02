import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const { toast } = await import('sonner')
const { default: Traffic } = await import('../Traffic')

const row = { id: 'x1', ts: 1_790_000_000, method: 'GET', host: 'app.example', url: '/login', url_template: '', status: 200, content_type: 'text/html', req_len: 0, resp_len: 12 }

function stubTraffic(detail: () => Response) {
  const fetchMock = vi.fn((input: RequestInfo | URL) =>
    Promise.resolve(
      String(input).includes('/api/traffic?')
        ? new Response(JSON.stringify({ rows: [row], total: 1, page: 0, size: 50 }), { status: 200 })
        : detail(),
    ),
  )
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}

function renderTraffic(path = '/traffic') {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter initialEntries={[path]}>
        <Traffic />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} })
  vi.stubGlobal('CSS', { escape: (s: string) => s })
  Element.prototype.scrollIntoView = vi.fn()
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.unstubAllEnvs()
})

describe('Traffic', () => {
  it('opens an exchange on click and stays closed after Escape', async () => {
    stubTraffic(() => new Response(JSON.stringify({ ...row, request: 'GET /login HTTP/1.1', response: 'HTTP/1.1 200 OK' }), { status: 200 }))
    const user = userEvent.setup()
    renderTraffic()
    const open = await screen.findByRole('button', { name: '/login' })
    expect(screen.queryByRole('region', { name: 'Exchange details' })).not.toBeInTheDocument()

    await user.click(open)
    expect(await screen.findByRole('region', { name: 'Exchange details' })).toBeInTheDocument()

    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('region', { name: 'Exchange details' })).not.toBeInTheDocument())
  })

  it('says when the response body was decoded', async () => {
    stubTraffic(() => new Response(JSON.stringify({ ...row, request: 'GET /login HTTP/1.1', response: 'HTTP 200\n\nhello', response_decoded: true }), { status: 200 }))
    const user = userEvent.setup()
    renderTraffic()
    await user.click(await screen.findByRole('button', { name: '/login' }))
    expect(await screen.findByText('Body decoded from its Content-Encoding.')).toBeInTheDocument()
  })

  it.each([['Time', 'ts'], ['Status', 'status'], ['Size', 'resp_len']])('sorts by %s', async (label, column) => {
    const fetchMock = stubTraffic(() => new Response('{}', { status: 200 }))
    const user = userEvent.setup()
    renderTraffic()
    await user.click(await screen.findByRole('button', { name: label }))
    await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => String(url).includes(`sort=${column}&order=desc`))).toBe(true))
  })

  it('stops a search whose filter has changed', async () => {
    const signals: AbortSignal[] = []
    vi.stubGlobal('fetch', vi.fn((_: RequestInfo | URL, init?: RequestInit) => {
      if (init?.signal) signals.push(init.signal)
      return new Promise(() => {})
    }))
    const user = userEvent.setup()
    renderTraffic('/traffic?host=first')
    await waitFor(() => expect(signals).toHaveLength(1))
    await user.type(screen.getByDisplayValue('first'), '.example')
    await waitFor(() => expect(signals[0].aborted).toBe(true))
  })

  it('applies filters from the URL to the first request', async () => {
    const fetchMock = stubTraffic(() => new Response('{}', { status: 200 }))
    renderTraffic('/traffic?host=app.example')
    await screen.findByRole('button', { name: '/login' })
    expect(String(fetchMock.mock.calls[0][0])).toContain('host=app.example')
  })

  it('searches bodies once the text is long enough', async () => {
    const fetchMock = stubTraffic(() => new Response('{}', { status: 200 }))
    const user = userEvent.setup()
    renderTraffic()
    await user.click(await screen.findByRole('button', { name: 'Body' }))
    const search = screen.getByLabelText('Search request and response bodies')
    await user.type(search, 'id')
    expect(await screen.findByText('Type at least 3 characters to search bodies.')).toBeInTheDocument()
    await user.type(search, '=')
    await waitFor(() => expect(screen.queryByText('Type at least 3 characters to search bodies.')).not.toBeInTheDocument())
    await waitFor(() => expect(String(fetchMock.mock.lastCall![0])).toContain('body=id%3D'))
    expect(fetchMock.mock.calls.filter(([url]) => String(url).includes('body='))).toHaveLength(1)
  })

  it('filters by status once it is whole', async () => {
    const fetchMock = stubTraffic(() => new Response('{}', { status: 200 }))
    const user = userEvent.setup()
    renderTraffic()
    const status = await screen.findByLabelText('Status codes')
    await user.type(status, '4x')
    expect(await screen.findByText('Type a whole status, such as 404 or 4xx.')).toBeInTheDocument()
    await user.type(status, 'x')
    await waitFor(() => expect(String(fetchMock.mock.lastCall![0])).toContain('status=4xx'))
    expect(screen.queryByText('Type a whole status, such as 404 or 4xx.')).not.toBeInTheDocument()
    expect(fetchMock.mock.calls.filter(([url]) => String(url).includes('status='))).toHaveLength(1)
  })

  it('filters by local time, sends it in UTC, and clears it', async () => {
    vi.stubEnv('TZ', 'America/New_York')
    const urls: URL[] = []
    vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
      const url = new URL(String(input), 'http://artex.test')
      urls.push(url)
      return Promise.resolve(new Response(JSON.stringify(url.searchParams.has('since') ? { rows: [], total: 0 } : { rows: [row], total: 1 }), { status: 200 }))
    }))
    const user = userEvent.setup()
    renderTraffic()
    fireEvent.change(await screen.findByLabelText('Since'), { target: { value: '2026-07-31T14:05' } })
    expect(await screen.findByText('No traffic matches these filters')).toBeInTheDocument()
    expect(urls.at(-1)!.searchParams.get('since')).toBe('2026-07-31T18:05:00.000Z')
    expect(urls.at(-1)!.searchParams.has('until')).toBe(false)
    fireEvent.change(screen.getByLabelText('Until'), { target: { value: '2026-07-31T14:06' } })
    await waitFor(() => expect(urls.at(-1)!.searchParams.get('until')).toBe('2026-07-31T18:06:00.000Z'))
    await user.click(screen.getAllByRole('button', { name: 'Clear filters' })[0])
    expect(await screen.findByRole('button', { name: '/login' })).toBeInTheDocument()
    expect(screen.getByLabelText('Since')).toHaveValue('')
    expect(screen.getByLabelText('Until')).toHaveValue('')
    expect(screen.queryByRole('button', { name: 'Clear filters' })).not.toBeInTheDocument()
  })

  it.each(['Since', 'Until'])('goes back to the first page when %s changes', async label => {
    const fetchMock = vi.fn((_: RequestInfo | URL) => Promise.resolve(new Response(JSON.stringify({ rows: [row], total: 120 }), { status: 200 })))
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()
    renderTraffic()
    await user.click(await screen.findByRole('button', { name: 'Next' }))
    await waitFor(() => expect(String(fetchMock.mock.lastCall![0])).toContain('page=1'))
    fireEvent.change(screen.getByLabelText(label), { target: { value: '2026-07-31T14:05' } })
    await waitFor(() => expect(String(fetchMock.mock.lastCall![0])).toMatch(new RegExp(`${label.toLowerCase()}=.*page=0`)))
  })

  it('says why a filter was refused', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(new Response(JSON.stringify({ error: 'status "4y" is not a code' }), { status: 400 }))))
    renderTraffic('/traffic?status=4y')
    expect(await screen.findByText('Failed to load traffic: status "4y" is not a code (400)')).toBeInTheDocument()
  })

  it('reports an exchange that cannot be loaded', async () => {
    stubTraffic(() => new Response('{}', { status: 404, statusText: 'Not Found' }))
    renderTraffic('/traffic?selected=x1')
    expect(await screen.findByText('Failed to load this exchange: 404 Not Found')).toBeInTheDocument()
  })
})

describe('an exchange', () => {
  it('copies a request as curl, or says why it cannot', async () => {
    const at = { ...row, method: 'POST', url: 'https://app.example/login' }
    let request = 'POST /login HTTP/1.1\nHost: app.example\nUser-Agent: a\nAccept: b\nContent-Type: c\n\n@x'
    stubTraffic(() => new Response(JSON.stringify({ ...at, request, response: 'HTTP 200' }), { status: 200 }))
    const user = userEvent.setup()
    renderTraffic('/traffic?selected=x1')
    await user.click(await screen.findByRole('button', { name: 'Copy as curl' }))
    const want = "curl -X 'POST' 'https://app.example/login' --globoff --path-as-is -H 'User-Agent: a' -H 'Accept: b' -H 'Content-Type: c' --data-raw '@x'"
    expect(await navigator.clipboard.readText()).toBe(want)

    cleanup()
    request = 'POST /login HTTP/1.1\n\n\uFFFD'
    renderTraffic('/traffic?selected=x1')
    await user.click(await screen.findByRole('button', { name: 'Copy as curl' }))
    expect(toast.error).toHaveBeenCalledWith(expect.stringContaining('bytes that are not text'))
    expect(await navigator.clipboard.readText()).toBe(want)
  })

  it.each([
    ['lists nested deep', `[${Array(20).fill('['.repeat(3000) + ']'.repeat(3000)).join()}]`, /too large or nested too deeply/],
    ['a long list', `[${Array(100_000).fill(1).join()}]`, /too large or nested too deeply/],
    ['many headers', `${'a: b\n'.repeat(50_000)}\n{"a":1}`, undefined],
    ['a response over the limit', 'a: b\n'.repeat(100_000), /Showing the first/],
  ])('shows %s without an element for each line', async (_, rest, note) => {
    const response = `HTTP 200\n${rest.startsWith('[') ? '\n' : ''}${rest}`
    stubTraffic(() => new Response(JSON.stringify({ ...row, request: 'GET / HTTP/1.1\n\n', response }), { status: 200 }))
    renderTraffic('/traffic?selected=x1')
    const pre = await waitFor(() => {
      const found = [...document.querySelectorAll('pre')].find(p => p.textContent.startsWith('HTTP 200'))
      expect(found).toBeDefined()
      return found!
    })
    expect(pre.querySelectorAll('*').length).toBeLessThan(5000)
    expect(pre.textContent.slice(0, 200_000)).toBe(response.slice(0, 200_000))
    if (note) expect(screen.getByText(note)).toBeInTheDocument()
  })

  it.each([['\u202Ea\u05D0 ', 30_000], ['\u2192a\u2190 ', undefined]])('draws less of text that changes direction: %j', async (part, drawn) => {
    const response = `HTTP 200\n\n${part.repeat(25_000)}`
    stubTraffic(() => new Response(JSON.stringify({ ...row, request: 'GET / HTTP/1.1\n\n', response }), { status: 200 }))
    renderTraffic('/traffic?selected=x1')
    await screen.findByRole('button', { name: 'Copy response' })
    const pre = [...document.querySelectorAll('pre')].find(p => p.textContent.startsWith('HTTP 200'))!
    expect(pre.textContent).toBe(response.slice(0, drawn))
  })
})
