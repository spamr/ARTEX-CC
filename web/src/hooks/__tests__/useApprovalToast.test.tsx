import { useState } from 'react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { Link, MemoryRouter, useLocation } from 'react-router-dom'
import { toast } from 'sonner'
import { Dialog, DialogContent, DialogTitle } from '../../components/ui/dialog'
import { Toaster } from '../../components/ui/sonner'
import type { SSEEvent } from '../useSSE'

let send: (type: string) => void

vi.mock('../useSSE', () => ({
  useSSE: (_url: string, onEvent: (e: SSEEvent) => void) => {
    send = type => act(() => onEvent({ type, data: { id: 'a1' } }))
  },
}))
const getApprovalCount = vi.hoisted(() => vi.fn<() => Promise<number>>())
vi.mock('../../lib/api/intercept', () => ({ getApprovalCount }))

const { APPROVAL_TOASTER } = await import('../useApprovalToast')
const { useSSERefresh } = await import('../useSSERefresh')

const title = 'A tool call is waiting for your approval'

const closeOverlays = () => {}

function Layout() {
  useSSERefresh(closeOverlays)
  const { pathname, search } = useLocation()
  const [dialog, setDialog] = useState(false)
  return (
    <>
      <p data-testid="at">{pathname + search}</p>
      {['/', '/findings', '/chat', '/intercept'].map(to => <Link key={to} to={to}>{to}</Link>)}
      <button onClick={() => setDialog(true)}>Open</button>
      <Dialog open={dialog} onOpenChange={setDialog}>
        <DialogContent aria-describedby={undefined}>
          <DialogTitle>Add</DialogTitle>
          <input aria-label="Name" />
        </DialogContent>
      </Dialog>
      <Toaster id={APPROVAL_TOASTER} />
      <Toaster />
    </>
  )
}

function open(path: string) {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter initialEntries={[path]}>
        <Layout />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

const go = (to: string) => userEvent.click(screen.getByRole('link', { name: to }))
const gone = () => waitFor(() => expect(screen.queryByText(title)).not.toBeInTheDocument())
const settle = () => act(() => new Promise<void>(resolve => setTimeout(resolve, 300)))

beforeEach(() => {
  vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener() {}, removeEventListener() {} }))
  vi.stubGlobal('ResizeObserver', class {
    changed: () => void
    constructor(changed: () => void) { this.changed = changed }
    observe() { this.changed() }
    disconnect() {}
  })
  getApprovalCount.mockResolvedValue(1)
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.unstubAllEnvs()
})

it('shows on a page opened while a call waits, until none does', async () => {
  open('/findings')
  expect(await screen.findByText(title)).toBeInTheDocument()
  const own = screen.getByText(title).closest('li')!
  expect(within(own).getAllByRole('button').map(b => b.textContent)).toEqual(['View', 'Dismiss'])
  expect(document.body).toHaveFocus()
  getApprovalCount.mockResolvedValue(0)
  send('approval_closed')
  await gone()
})

it('lets the keyboard through, and gives the focus back when it goes', async () => {
  open('/findings')
  await screen.findByText(title)
  const last = screen.getByRole('button', { name: 'Open' })
  act(() => last.focus())
  await userEvent.tab()
  await userEvent.tab()
  expect(screen.getByRole('button', { name: 'View' })).toHaveFocus()
  await userEvent.tab()
  expect(screen.getByRole('button', { name: 'Dismiss' })).toHaveFocus()
  await userEvent.tab()
  expect(document.activeElement?.closest('[data-sonner-toaster]') ?? null).toBeNull()

  act(() => last.focus())
  await userEvent.tab()
  await userEvent.tab()
  await userEvent.tab()
  await userEvent.keyboard('{Enter}')
  await gone()
  expect(last).toHaveFocus()
})

it('can be dismissed over an open dialog, which keeps what was typed', async () => {
  getApprovalCount.mockResolvedValue(0)
  open('/findings')
  await userEvent.click(screen.getByRole('button', { name: 'Open' }))
  await userEvent.type(screen.getByLabelText('Name'), 'files')
  getApprovalCount.mockResolvedValue(1)
  send('approval_requested')
  // index.css, which is not loaded here, lets the toast take the click.
  await userEvent.setup({ pointerEventsCheck: 0 }).click(await screen.findByRole('button', { name: 'Dismiss', hidden: true }))
  await gone()
  expect(screen.getByLabelText('Name')).toHaveValue('files')
  expect(screen.getByLabelText('Name')).toHaveFocus()
})

it('is not covered by another toast that stays', async () => {
  open('/findings')
  await screen.findByText(title)
  act(() => void toast.error('Change #7 is unowned', { duration: Infinity }))
  const other = (await screen.findByText('Change #7 is unowned')).closest('ol')
  const own = screen.getByText(title).closest('ol')
  expect(other).not.toBe(own)
  expect(own?.children).toHaveLength(1)
  expect(document.documentElement.style.getPropertyValue('--approval-toast-height')).not.toBe('')
  await userEvent.click(screen.getByRole('button', { name: 'Dismiss' }))
  await gone()
  expect(document.documentElement.style.getPropertyValue('--approval-toast-height')).toBe('')
  expect(screen.getByText('Change #7 is unowned')).toBeInTheDocument()
})

it('keeps other toasts below when a new call follows right after a decision', async () => {
  open('/findings')
  await screen.findByText(title)
  getApprovalCount.mockResolvedValue(0)
  send('approval_closed')
  await waitFor(() => expect(document.querySelector('.approval-toast[data-removed=true]')).not.toBeNull())
  getApprovalCount.mockResolvedValue(1)
  send('approval_requested')
  await settle()
  expect(document.querySelectorAll('.approval-toast')).toHaveLength(1)
  expect(document.documentElement.style.getPropertyValue('--approval-toast-height')).not.toBe('')
})

it('leads to the approvals, and comes back if the call still waits', async () => {
  open('/findings')
  await userEvent.click(await screen.findByRole('button', { name: 'View' }))
  expect(screen.getByTestId('at')).toHaveTextContent('/intercept?tab=approvals')
  await gone()
  await go('/')
  expect(await screen.findByText(title)).toBeInTheDocument()
})

it('stays dismissed for the same calls and shows again for a new one', async () => {
  getApprovalCount.mockResolvedValue(2)
  open('/findings')
  await userEvent.click(await screen.findByRole('button', { name: 'Dismiss' }))
  await gone()
  for (const to of ['/', '/chat', '/findings']) await go(to)
  getApprovalCount.mockResolvedValue(1)
  send('approval_closed')
  await settle()
  expect(screen.queryByText(title)).not.toBeInTheDocument()

  // One decided, one new: the count alone does not show it.
  send('approval_requested')
  expect(await screen.findByText(title)).toBeInTheDocument()
})

it('shows again when the count rises without an event', async () => {
  open('/findings')
  await userEvent.click(await screen.findByRole('button', { name: 'Dismiss' }))
  await gone()
  getApprovalCount.mockResolvedValue(2)
  send('approval_closed')
  expect(await screen.findByText(title)).toBeInTheDocument()
})

it.each(['/chat', '/intercept'])('leaves it to the page that shows the call: %s', async path => {
  open(path)
  await settle()
  expect(screen.queryByText(title)).not.toBeInTheDocument()
  await go('/findings')
  expect(await screen.findByText(title)).toBeInTheDocument()
})

it('does not greet visitors of the demo, where a call always waits', async () => {
  vi.stubEnv('MODE', 'demo')
  open('/findings')
  await settle()
  expect(getApprovalCount).toHaveBeenCalled()
  expect(screen.queryByText(title)).not.toBeInTheDocument()
})
