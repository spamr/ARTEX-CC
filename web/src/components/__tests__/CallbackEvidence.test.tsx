import { afterEach, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { Callback, CallbackBinding } from '../../lib/types'
import { CallbackEvidence } from '../CallbackEvidence'

const received_at = '2026-12-28T10:00:00Z'
const callbacks: Record<number, Callback> = {
  11: { id: 11, protocol: 'dns', full_id: 'x.abc', query_name: 'abc.oob.example.com', dns_qtype: 'A', source_ip: '198.51.100.4', in_scope_source: false, received_at },
  12: { id: 12, protocol: 'http', full_id: 'x.abc', http_method: 'GET', http_path: '/<b>hi</b>', source_ip: '203.0.113.9', in_scope_source: true, label: 'url parameter', body_size: 9000, received_at },
  13: { id: 13, protocol: 'dns', subdomain: 'abc', received_at },
}
const bindings: CallbackBinding[] = [
  { id: 1, finding_id: 1, role: 'supporting', note: '', position: 0, interaction: callbacks[11] },
  { id: 2, finding_id: 1, role: 'proof', note: 'sent by GET /fetch', position: 1, interaction: callbacks[12] },
  { id: 3, finding_id: 1, role: 'baseline', note: '', position: 2, interaction: callbacks[13] },
]

function show(fetch: (url: string) => Response) {
  const spy = vi.fn(async (url: string) => fetch(url))
  vi.stubGlobal('fetch', spy)
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <CallbackEvidence bindings={bindings} />
    </QueryClientProvider>,
  )
  return spy
}

const row = (name: RegExp) => screen.getByRole('button', { name })

afterEach(() => vi.unstubAllGlobals())

it('describes the callbacks a finding cites', () => {
  const fetch = show(() => Response.json({}))
  expect(screen.getByText('Callback evidence (3)')).toBeInTheDocument()
  const dns = row(/^DNS\s*supporting/)
  expect(dns).toHaveTextContent('A abc.oob.example.com')
  expect(dns).toHaveTextContent('from 198.51.100.4,')
  expect(dns).not.toHaveTextContent('in scope')
  const http = row(/^HTTP\s*proof/)
  expect(http).toHaveTextContent('GET x.abc')
  expect(http).toHaveTextContent('from 203.0.113.9,')
  // Apart from the address, which can be text the sender chose.
  expect(screen.getByText('in scope').parentElement).not.toHaveTextContent(/^from/)
  expect(http).toHaveTextContent(/in scope.*from/)
  expect(http).toHaveTextContent('Planted in: url parameter')
  expect(http).toHaveTextContent('sent by GET /fetch')
  const bare = row(/baseline/)
  expect(bare).toHaveTextContent(/^DNSbaselineabc/)
  expect(bare).not.toHaveTextContent('from')
  expect(bare).not.toHaveTextContent('Planted in')
  expect(bare.querySelector('time')).toHaveAttribute('datetime', '2026-12-28T10:00:00.000Z')
  expect(screen.getByText(/not who sent it/)).toBeInTheDocument()
  expect(fetch).not.toHaveBeenCalled()
})

it('shows what a callback sent, as text, when opened', async () => {
  const fetch = show(() =>
    Response.json({
      interaction: { ...callbacks[12], headers: [{ name: 'Host', value: 'x.abc' }, { name: 'User-Agent', value: 'curl' }] },
      body: '<img src=x onerror=alert(1)>',
      body_truncated: true,
    }),
  )
  fireEvent.click(row(/^HTTP\s*proof/))
  expect(screen.getByRole('status', { name: 'Loading callback' })).toBeInTheDocument()
  expect(row(/^HTTP\s*proof/)).toHaveAttribute('aria-expanded', 'true')
  const raw = await screen.findByText(/onerror/)
  expect(raw.textContent).toBe('GET /<b>hi</b>\nHost: x.abc\nUser-Agent: curl\n\n<img src=x onerror=alert(1)>')
  expect(document.querySelector('img, b')).toBeNull()
  expect(screen.getByText('Only the start of the 8.8 KB body was kept.')).toBeInTheDocument()
  expect(new URL(fetch.mock.calls[0][0]).pathname).toBe('/api/callbacks/12')
  const pageKeys = vi.fn()
  document.addEventListener('keydown', pageKeys)
  fireEvent.keyDown(raw, { key: 'ArrowDown' })
  expect(pageKeys).not.toHaveBeenCalled()
  fireEvent.keyDown(raw, { key: 'Escape' })
  expect(pageKeys).toHaveBeenCalledTimes(1)
  document.removeEventListener('keydown', pageKeys)
  fireEvent.click(row(/^HTTP\s*proof/))
  expect(screen.queryByText(/onerror/)).toBeNull()
})

it('says when nothing was recorded, and when a callback cannot be read', async () => {
  const fetch = show(url => (url.endsWith('/13') ? Response.json({ interaction: callbacks[13], body: '', body_truncated: false }) : new Response('', { status: 500, statusText: 'Down' })))
  fireEvent.click(row(/baseline/))
  expect(await screen.findByText('No headers or body were recorded.')).toBeInTheDocument()
  expect(screen.queryByText(/Only the start/)).toBeNull()
  fireEvent.click(row(/^DNS\s*supporting/))
  expect(await screen.findByText(/500 Down/)).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
  expect(fetch).toHaveBeenCalledTimes(3)
})
