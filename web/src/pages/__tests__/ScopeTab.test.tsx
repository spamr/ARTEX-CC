import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import type { ScopeEntry } from '../../lib/api/scope'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const { ScopeTab } = await import('../Tasks')

const created_at = '2026-12-01T12:00:00Z'
const entries: ScopeEntry[] = [
  { id: 1, table: 'task', kind: 'cidr', value: '0.0.0.0/0', source: 'manual', pending: false, created_at, ignored: '0.0.0.0/0 is too broad for scope' },
  { id: 2, table: 'task', kind: 'root_domain', value: 'example.com', source: 'manual', pending: false, created_at },
]

function renderTab(body: object = { entries }, status = 200) {
  vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(new Response(JSON.stringify(body), { status }))))
  return render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter>
        <ScopeTab />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('ScopeTab', () => {
  it('marks too-broad entries as ignored with the reason', async () => {
    renderTab()
    const broad = (await screen.findByText('0.0.0.0/0')).closest('li')!
    expect(within(broad).getByText('ignored')).toBeInTheDocument()
    expect(within(broad).getByText(/Ignored by scope checks: 0\.0\.0\.0\/0 is too broad/)).toBeInTheDocument()
    expect(within(broad).getByRole('button', { name: 'Remove' })).toBeInTheDocument()

    const narrow = screen.getByText('example.com').closest('li')!
    expect(within(narrow).queryByText('ignored')).not.toBeInTheDocument()
    expect(screen.getByText(/1 entry is too broad to enforce/)).toBeInTheDocument()
  })

  it('says nothing is in scope when the engagement no longer exists', async () => {
    renderTab({ error: 'engagement 5 does not exist, so no target is in scope' }, 404)
    expect(await screen.findByText(/engagement 5 does not exist, so no target is in scope/)).toBeInTheDocument()
    expect(screen.queryByText(/Every target is allowed/)).not.toBeInTheDocument()
  })

  it('names the engagement agents work on when it is not the served one', async () => {
    renderTab({ entries, active: { id: 7, exploration_id: 9, goal: 'Other notes', served: 3 } })
    const notice = await screen.findByText(/working on engagement 7 \(Other notes\).*shows engagement 3/)
    expect(notice).toHaveTextContent('approval in engagement 7 are not listed here: to approve them, set task_id to 7 and exploration_id to 9 in .artex.json and restart serve.')
  })

  it('does not mention another engagement otherwise', async () => {
    renderTab()
    await screen.findByText('example.com')
    expect(screen.queryByText(/working on engagement/)).not.toBeInTheDocument()
  })

  it("lists a waiting company's lines under it, not as enforced", async () => {
    renderTab({
      entries: [
        ...entries,
        { id: 3, table: 'task', kind: 'company', value: 'Acme', source: 'agent', pending: true, created_at },
        { id: 1, table: 'company', kind: 'domain', value: 'acme.example', company: 'Acme', source: 'agent', pending: true, with_company: true, created_at },
        { id: 2, table: 'company', kind: 'domain', value: 'late.example', company: 'Acme', source: 'agent', pending: true, created_at },
      ],
    })
    const company = (await screen.findByText(/Approving Acme also enforces/)).closest('li')!
    expect(within(company).getByText('acme.example')).toBeInTheDocument()
    expect(within(company).queryByText('late.example')).not.toBeInTheDocument()
    expect(screen.getAllByText('acme.example')).toHaveLength(1)
    const late = screen.getByText('late.example').closest('li')!
    expect(within(late).getByRole('button', { name: 'Approve' })).toBeInTheDocument()
  })
})
