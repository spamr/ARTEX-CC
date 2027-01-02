import { beforeEach, describe, it, expect, vi } from 'vitest'
import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import type { ScopeEntry } from '../../lib/api/scope'
import type { EngagementData } from '../../lib/types'

const getScope = vi.hoisted(() => vi.fn<() => Promise<ScopeEntry[]>>())
const getEngagement = vi.hoisted(() => vi.fn<() => Promise<EngagementData | undefined>>())
const getApprovalCount = vi.hoisted(() => vi.fn<() => Promise<number>>())
const onMobileClose = vi.fn()
const usePreferences = vi.hoisted(() => vi.fn(() => ({ sidebar_collapsed: false, setSidebarCollapsed: vi.fn() })))

vi.mock('../../lib/api', () => ({ getEngagement }))
vi.mock('../../lib/api/scope', () => ({ getScope }))
vi.mock('../../lib/api/intercept', () => ({ getApprovalCount }))
vi.mock('../../stores/preferences', () => ({ usePreferences }))

const { Sidebar } = await import('../Sidebar')

function entry(id: number, table: ScopeEntry['table'], pending: boolean): ScopeEntry {
  return { id, table, kind: 'root_domain', value: `e${id}.example`, pending, created_at: '2026-12-21T00:00:00Z' }
}

function tree(client: QueryClient, mobileOpen: boolean, path = '/') {
  return (
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <Sidebar mobileOpen={mobileOpen} onMobileClose={onMobileClose} />
      </MemoryRouter>
    </QueryClientProvider>
  )
}

function renderSidebar({ mobileOpen = false, path = '/' } = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const { rerender } = render(tree(client, mobileOpen, path))
  return { client, rerender: () => rerender(tree(client, mobileOpen, path)) }
}

const collapse = (sidebar_collapsed: boolean) => usePreferences.mockReturnValue({ sidebar_collapsed, setSidebarCollapsed: vi.fn() })
const scopeLink = () => screen.getByRole('link', { name: /Scope/ })
const findingsLink = () => screen.getByRole('link', { name: /Findings/ })
const badgeDot = (link: HTMLElement) => link.querySelector('[data-slot=nav-badge-dot]')

vi.stubGlobal('ResizeObserver', class {
  observe() {}
  unobserve() {}
  disconnect() {}
})

Element.prototype.scrollIntoView = vi.fn()

beforeEach(() => {
  localStorage.clear()
  onMobileClose.mockClear()
  getScope.mockResolvedValue([])
  getEngagement.mockResolvedValue(undefined)
  getApprovalCount.mockResolvedValue(0)
  collapse(false)
})

describe('Sidebar scope badge', () => {
  it('counts pending task and company scope entries', async () => {
    getScope.mockResolvedValue([entry(1, 'task', true), entry(2, 'company', true), entry(3, 'task', false), { ...entry(4, 'company', true), with_company: true }])
    renderSidebar()
    expect(await within(scopeLink()).findByText('2')).toBeInTheDocument()
  })

  it('drops the badge when /api/scope starts failing, rather than keeping the last count', async () => {
    getScope.mockResolvedValue([entry(1, 'task', true)])
    const { client } = renderSidebar()
    expect(await within(scopeLink()).findByText('1')).toBeInTheDocument()

    // React Query keeps the last successful data when a refetch fails.
    getScope.mockRejectedValue(new Error('500 Internal Server Error'))
    await act(() => client.refetchQueries({ queryKey: ['scope'] }))
    await waitFor(() => expect(within(scopeLink()).queryByText('1')).not.toBeInTheDocument())
  })
})

describe('Sidebar link names', () => {
  it('names links after their label, with what the badge counts', async () => {
    collapse(true)
    getScope.mockResolvedValue([entry(1, 'task', true)])
    getApprovalCount.mockResolvedValue(2)
    getEngagement.mockResolvedValue({
      findings_total: 2,
      finding_list: [{ severity: 'high' }, { severity: 'low' }],
    } as unknown as EngagementData)
    renderSidebar()

    expect(await screen.findByRole('link', { name: 'Scope, 1 awaiting approval' })).toBeInTheDocument()
    expect(await screen.findByRole('link', { name: 'Findings, 2 recorded, some critical or high' })).toBeInTheDocument()
    expect(await screen.findByRole('link', { name: 'Intercept, 2 awaiting approval' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Dashboard' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Source (AGPL-3.0)' })).toBeInTheDocument()
  })

  it.each([
    ['collapsed', true],
    ['expanded', false],
  ])('shows a tooltip on focus only where the label is hidden: %s', async (_, collapsed) => {
    collapse(collapsed)
    renderSidebar()

    act(() => screen.getByRole('link', { name: 'Dashboard' }).focus())
    if (collapsed) expect(await screen.findByRole('tooltip')).toHaveTextContent('Dashboard')
    else expect(screen.queryByRole('tooltip')).not.toBeInTheDocument()
  })

  it('closes the tooltip when the link is followed', async () => {
    collapse(true)
    renderSidebar()

    const link = screen.getByRole('link', { name: 'Chat' })
    act(() => link.focus())
    expect(await screen.findByRole('tooltip')).toBeInTheDocument()
    act(() => link.click())
    await waitFor(() => expect(screen.queryByRole('tooltip')).not.toBeInTheDocument())
  })
})

describe('Sidebar approval badge', () => {
  it.each([false, true])('moves once when a call arrives, not on load: collapsed %s', async collapsed => {
    collapse(collapsed)
    getApprovalCount.mockResolvedValue(1)
    const { client } = renderSidebar()
    const link = await screen.findByRole('link', { name: 'Intercept, 1 awaiting approval' })
    expect(link.querySelector('.animate-in')).toBeNull()

    getApprovalCount.mockResolvedValue(2)
    await act(() => client.refetchQueries({ queryKey: ['approvals', 'count'] }))
    await waitFor(() => expect(link.querySelector('.animate-in')).not.toBeNull())
    await waitFor(() => expect(link.querySelector('.animate-in')).toBeNull())

    getApprovalCount.mockResolvedValue(1)
    await act(() => client.refetchQueries({ queryKey: ['approvals', 'count'] }))
    await waitFor(() => expect(link).toHaveAccessibleName('Intercept, 1 awaiting approval'))
    expect(link.querySelector('.animate-in')).toBeNull()
  })
})

describe('Sidebar collapsed badge dots', () => {
  it('replaces the count with an urgent dot when collapsed', async () => {
    collapse(true)
    getScope.mockResolvedValue([entry(1, 'task', true)])
    renderSidebar()

    await waitFor(() => expect(badgeDot(scopeLink())).toHaveClass('bg-destructive'))
    expect(within(scopeLink()).queryByText('1')).not.toBeInTheDocument()
  })

  it('shows a neutral dot when nothing is urgent', async () => {
    collapse(true)
    getEngagement.mockResolvedValue({
      findings_total: 2,
      finding_list: [{ severity: 'medium' }],
    } as unknown as EngagementData)
    renderSidebar()

    await waitFor(() => expect(badgeDot(findingsLink())).toHaveClass('bg-muted-foreground'))
  })

  it('shows the count and no dot when expanded', async () => {
    getScope.mockResolvedValue([entry(1, 'task', true)])
    renderSidebar()

    expect(await within(scopeLink()).findByText('1')).toBeInTheDocument()
    expect(badgeDot(scopeLink())).toBeNull()
  })
})

describe('Sidebar group folding', () => {
  it('hides the items of a closed group and remembers it', async () => {
    const user = userEvent.setup()
    renderSidebar()

    await user.click(screen.getByRole('button', { name: 'Functions' }))
    expect(screen.queryByRole('link', { name: 'Dashboard' })).not.toBeInTheDocument()

    cleanup()
    renderSidebar()
    expect(screen.queryByRole('link', { name: 'Dashboard' })).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Functions' }))
    expect(screen.getByRole('link', { name: 'Dashboard' })).toBeInTheDocument()
  })

  it('keeps a closed group reachable when the sidebar is collapsed', async () => {
    const user = userEvent.setup()
    const { rerender } = renderSidebar()
    await user.click(screen.getByRole('button', { name: 'Functions' }))

    collapse(true)
    rerender()
    expect(screen.getByRole('link', { name: 'Dashboard' })).toBeInTheDocument()
  })

  it('says on a closed group that something inside needs attention', async () => {
    const user = userEvent.setup()
    getScope.mockResolvedValue([entry(1, 'task', true)])
    renderSidebar()
    expect(await within(scopeLink()).findByText('1')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Operations' }))
    expect(screen.getByRole('button', { name: 'Operations, needs attention' })).toBeInTheDocument()
  })
})

describe('Sidebar mobile drawer', () => {
  it('opens as a dialog that closes on Escape and when a page is chosen', async () => {
    const user = userEvent.setup()
    renderSidebar({ mobileOpen: true })
    const drawer = screen.getByRole('dialog', { name: 'Navigation' })

    await user.click(within(drawer).getByRole('link', { name: 'Chat' }))
    expect(onMobileClose).toHaveBeenCalledTimes(1)

    await user.keyboard('{Escape}')
    expect(onMobileClose).toHaveBeenCalledTimes(2)
  })
})
