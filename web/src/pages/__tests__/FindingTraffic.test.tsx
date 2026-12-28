import { afterEach, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import type { FindingDetail } from '../../lib/types'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const { default: Findings } = await import('../Findings')

const binding = { finding_id: 1, role: 'proof', note: '' }
const finding: FindingDetail = {
  id: 1, node_id: 0, vulnclass: 'missing-auth', severity: 'high', summary: 'Redis answers anyone', state: 'confirmed', status: 'pending', merged_into: 0, dismissed: false, dismiss_reason: '',
  traffic_bindings: [
    { ...binding, id: 1, position: 0, snapshot_id: 'tcp-1767268800000-0001', tcp_stream: { id: 'tcp-1767268800000-0001', host: '2001:db8::1', port: 6379, started_at: 1767268800000, ended_at: 1767268800000, duration_ms: 0, c2s_bytes: 6, s2c_bytes: 2048, truncated: true } },
    { ...binding, id: 2, position: 1, snapshot_id: 'tcp-1767268800000-0002', missing: true },
    { ...binding, id: 3, position: 2, snapshot_id: '1767268800-0001' },
  ],
  oob_bindings: [{ ...binding, id: 1, position: 0, interaction: { id: 7, protocol: 'dns', query_name: 'abc.oob.example.com', received_at: '2026-12-28T10:00:00Z' } }],
}

afterEach(() => vi.unstubAllGlobals())

function show(finding: FindingDetail) {
  vi.stubGlobal('fetch', vi.fn(async (input: string) => Response.json(input.endsWith('/findings') ? [finding] : finding)))
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter initialEntries={['/findings?id=1']}>
        <Findings />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

const link = async (id: string) => (await screen.findByText(id)).closest('a')!

it('describes the TCP streams and callbacks a finding cites', async () => {
  show(finding)
  const stream = await link('tcp-1767268800000-0001')
  expect(stream).toHaveAttribute('href', '/traffic?selected=tcp-1767268800000-0001')
  expect(stream).toHaveTextContent('TCP [2001:db8::1]:6379, 6 B sent, 2.0 KB received, truncated')
  expect(await link('tcp-1767268800000-0002')).toHaveTextContent("Not in this server's recorded traffic")
  expect(await link('1767268800-0001')).not.toHaveTextContent('recorded')
  expect(screen.getByText('Callback evidence (1)')).toBeInTheDocument()
})

it('has no callback section for a finding that cites none', async () => {
  show({ ...finding, oob_bindings: [] })
  await link('1767268800-0001')
  expect(screen.queryByText(/Callback evidence/)).toBeNull()
})
