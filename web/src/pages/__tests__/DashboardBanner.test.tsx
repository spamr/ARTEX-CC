import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'

const mockEngagement = vi.hoisted(() => ({ value: {} as Record<string, unknown> }))

vi.mock('../../lib/api', () => ({
  getEngagement: vi.fn(async () => mockEngagement.value),
  getActivity: vi.fn(async () => []),
  getAssets: vi.fn(async () => ({ assets: [], total: 0 })),
}))

const { Dashboard } = await import('../Dashboard')

function renderDashboard() {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('Dashboard', () => {
  it('shows the unowned change banner from the engagement data', async () => {
    mockEngagement.value = {
      task_id: 1,
      exploration_id: 2,
      description: '',
      goal: '',
      done_intents_total: 0,
      frontier_open: 0,
      findings_total: 0,
      facts: 0,
      coverage: {},
      unrestored_target_changes: [{ id: 3, target: '192.0.2.5', resource: '/etc/sudoers', kind: 'file', intent_id: 41, unowned: 'claim_lapsed' }],
      unowned_target_changes: { count: 1, change_ids: [3], over_threshold: [3], threshold_minutes: 10 },
    }
    renderDashboard()
    expect(await screen.findByRole('alert')).toHaveTextContent('1 target change has had no live owner for over 10 min')
    expect(screen.getByRole('link', { name: '#3 192.0.2.5: /etc/sudoers' })).toHaveAttribute('href', '/graph?focus=41')
  })

  it('renders empty coverage when the engagement response omits it (deleted or missing engagement)', async () => {
    // /api/engagement leaves out `coverage` when the bound engagement no longer
    // exists (or serve has none), which used to crash the dashboard with
    // "Cannot read properties of undefined (reading 'entries')".
    mockEngagement.value = {
      task_id: 1,
      exploration_id: 2,
      description: '',
      goal: '',
      done_intents_total: 0,
      frontier_open: 0,
      findings_total: 0,
      facts: 0,
    }
    renderDashboard()
    expect(await screen.findByText('No coverage data yet')).toBeInTheDocument()
  })

  it('leaves risk classes without an entry out of the coverage ring', async () => {
    mockEngagement.value = {
      task_id: 1,
      exploration_id: 2,
      description: '',
      goal: '',
      done_intents_total: 0,
      frontier_open: 0,
      findings_total: 0,
      facts: 0,
      coverage: { entries: 5, gaps: 4, unexamined: 3 },
    }
    renderDashboard()
    expect(await screen.findByText('Tested: 4')).toBeInTheDocument()
    expect(screen.getByText('Needs follow-up: 1')).toBeInTheDocument()
  })
})
