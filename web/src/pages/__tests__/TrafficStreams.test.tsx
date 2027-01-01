import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import type { TCPStreamDetail } from '../../lib/types'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const { default: Traffic } = await import('../Traffic')

const CHUNK = 32 * 1024
const redis: TCPStreamDetail = {
  id: 'tcp-1767268800000-0001', host: 'db.example', port: 6379, started_at: 1767268800000, ended_at: 1767268801500, duration_ms: 1500,
  c2s_bytes: 6, s2c_bytes: 5_000_000, c2s_kept: 6, s2c_kept: 3 * CHUNK - 10, truncated: true, identity: 'chat/1', tag_valid: true, client_addr: '127.0.0.1',
}
const sent = new TextEncoder().encode('INFO\r\n')
const received = Uint8Array.from({ length: redis.s2c_kept }, (_, i) => 0x61 + Math.floor(i / CHUNK))

const exchange = { id: '1767268800-0001', ts: 1767268800, host: 'web.example', method: 'GET', url_template: '/', url: 'http://web.example/', status: 200, content_type: 'text/html', resp_len: 2, rewritten: false }

let exchanges: object[]
let requests: string[]

beforeEach(() => {
  exchanges = []
  requests = []
  vi.stubGlobal('ResizeObserver', class {
    observe() {}
    unobserve() {}
    disconnect() {}
  })
  vi.stubGlobal('CSS', { escape: (s: string) => s })
  Element.prototype.scrollIntoView = vi.fn()
  Element.prototype.setPointerCapture = vi.fn()
  vi.stubGlobal('fetch', vi.fn(async (input: string) => {
    requests.push(input)
    const url = new URL(input, 'http://localhost')
    const at = Number(url.searchParams.get('offset'))
    const slice = (b: Uint8Array) => b.slice(at, at + Number(url.searchParams.get('limit')))
    switch (url.pathname) {
      case '/api/traffic': return Response.json({ rows: exchanges, total: exchanges.length })
      case `/api/traffic/${exchange.id}`: return Response.json({ ...exchange, request: 'GET / HTTP/1.1', response: 'HTTP/1.1 200 OK' })
      case '/api/traffic/streams': return Response.json({ rows: [redis], total: 1 })
      case `/api/traffic/streams/${redis.id}`: return Response.json(redis)
      case `/api/traffic/streams/${redis.id}/data`: return new Response(slice(url.searchParams.get('direction') === 'c2s' ? sent : received))
    }
    return Response.json({ error: 'TCP stream not found' }, { status: 404, statusText: 'Not Found' })
  }))
})

afterEach(() => vi.unstubAllGlobals())

function show(path: string) {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter initialEntries={[path]}>
        <Traffic />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('Traffic TCP streams', () => {
  it('switches from exchanges to the list of streams', async () => {
    show('/traffic')
    expect(await screen.findByText('No traffic captured yet')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'TCP streams' }))
    const row = (await screen.findByText('db.example')).closest('tr')!
    for (const text of ['6379', 'chat/1', '6 B', '4.8 MB', 'truncated']) {
      expect(within(row).getByText(text)).toBeInTheDocument()
    }
    expect(requests.some(r => r.includes('/data'))).toBe(false)
  })

  it('opens the stream a finding links to and reads one chunk at a time', async () => {
    show(`/traffic?selected=${redis.id}`)
    const server = await screen.findByRole('region', { name: 'Server to client' })
    expect(await within(server).findByText('a'.repeat(CHUNK))).toBeInTheDocument()
    expect(within(server).getByText('first 96 KB recorded')).toBeInTheDocument()
    expect(within(server).getByText('1 of 3')).toBeInTheDocument()
    fireEvent.click(within(server).getByRole('button', { name: 'Last' }))
    expect(await within(server).findByText('c'.repeat(CHUNK - 10))).toBeInTheDocument()
    expect(within(server).getByRole('button', { name: 'Next' })).toBeDisabled()
    expect(requests.filter(r => r.includes('direction=s2c'))).toHaveLength(2)

    const client = screen.getByRole('region', { name: 'Client to server' })
    expect(within(client).getByText('INFO')).toBeInTheDocument()
    expect(within(client).queryByText('recorded', { exact: false })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Hex' }))
    await waitFor(() => expect(client.querySelector('pre')!.textContent).toMatch(/^000000 {2}49 4e 46 4f 0d 0a .*INFO\.\.$/))
  })

  it('says when the stream is gone', async () => {
    show('/traffic?selected=tcp-1767268800000-0009')
    expect(await screen.findByText(/Failed to load this stream:.*404/)).toBeInTheDocument()
  })

  it.each([['HTTP', '/traffic', 'web.example'], ['TCP', '/traffic?view=tcp', 'db.example']])('keeps the height the %s detail panel was dragged to', async (_, path, host) => {
    exchanges = [exchange]
    show(path)
    const row = (await screen.findAllByText(host))[0].closest('tr')!
    const panel = () => screen.queryByRole('region', { name: /^(Exchange|Stream) details$/ })
    fireEvent.click(row)
    await waitFor(() => expect(panel()).toHaveStyle({ height: '360px' }))
    const handle = screen.getByRole('separator', { name: 'Resize details' })
    fireEvent.pointerDown(handle, { clientY: 300, pointerId: 1 })
    fireEvent.pointerMove(handle, { clientY: 380, pointerId: 1 })
    fireEvent.lostPointerCapture(handle, { pointerId: 1 })
    expect(panel()).toHaveStyle({ height: '280px' })
    fireEvent.keyDown(handle, { key: 'ArrowUp' })
    expect(panel()).toHaveStyle({ height: '320px' })

    fireEvent.keyDown(document, { key: 'Escape' })
    expect(panel()).toBeNull()
    fireEvent.click(row)
    await waitFor(() => expect(panel()).toHaveStyle({ height: '320px' }))
  })
})
