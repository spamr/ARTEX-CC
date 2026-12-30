import { afterEach, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import Intercept from '../Intercept'

afterEach(() => vi.unstubAllGlobals())

it('shows the time left on pending approvals that have a deadline', async () => {
  const approval = { conversation_id: '', tool_input: {}, created_at: new Date().toISOString() }
  const approvals = [
    { ...approval, id: 'a1', tool_name: 'Bash', status: 'pending', expires_in_ms: 150_000 },
    { ...approval, id: 'a2', tool_name: 'Write', status: 'pending' },
    { ...approval, id: 'a3', tool_name: 'WebFetch', status: 'expired', expires_at: new Date().toISOString() },
  ]
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} })
  vi.stubGlobal(
    'fetch',
    vi.fn((url: string) => Promise.resolve(new Response(JSON.stringify(url.startsWith('/api/approvals') ? approvals : [])))),
  )
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <Intercept />
      </MemoryRouter>
    </QueryClientProvider>,
  )
  await userEvent.click(screen.getByRole('tab', { name: /Approvals/ }))
  const row = (tool: string) => within(screen.getByText(tool).closest('tr')!)
  expect(await screen.findByText('Bash')).toBeInTheDocument()
  expect(row('Bash').getByRole('timer')).toHaveTextContent(/^2m \d+s left$/)
  expect(row('Write').queryByRole('timer')).toBeNull()
  expect(row('Write').getByRole('button', { name: 'Approve...' })).toBeInTheDocument()
  expect(row('WebFetch').queryByRole('timer')).toBeNull()
})

it('draws a cut call in the order it runs', async () => {
  const approval = { id: 'a1', conversation_id: '', created_at: new Date().toISOString(), status: 'pending', tool_name: 'Bash', tool_input: { command: 'ls \u2067; id' } }
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} })
  vi.stubGlobal('fetch', vi.fn((url: string) => Promise.resolve(new Response(JSON.stringify(url.startsWith('/api/approvals') ? [approval] : [])))))
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <Intercept />
      </MemoryRouter>
    </QueryClientProvider>,
  )
  await userEvent.click(screen.getByRole('tab', { name: /Approvals/ }))
  const text = await screen.findByText('ls <U+2067>; id')
  expect(text).toHaveClass('[direction:ltr]', '[unicode-bidi:bidi-override]')
  expect(text.closest('[title]')).toBeNull()
})

it('approves a call only after showing all of it', async () => {
  const command = `rm -rf ./loot ${'x'.repeat(200)}`
  const approval = { conversation_id: '', created_at: new Date().toISOString(), status: 'pending', expires_in_ms: 150_000 }
  let approvals = [
    { ...approval, id: 'a1', tool_name: 'Bash', tool_input: { command }, risk: { score: 70, level: 'high', reasons: ['destructive command'] },
      files: [{ path: '/ws/scan.sh', size: 8, sha256: 'ab12' }], files_notes: ['The command writes one of them.'], files_same_name: true },
    { ...approval, id: 'a2', tool_name: 'mcp__artex__add_task_scope', tool_input: { note: 'n'.repeat(120), kind: 'cidr', value: '0.0.0.0/0' }, risk: { score: 10, level: 'low' } },
  ]
  const decided: string[] = []
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} })
  vi.stubGlobal(
    'fetch',
    vi.fn((url: string, init?: RequestInit) => {
      if (init?.method === 'POST') decided.push(`${url} ${init.body}`)
      return Promise.resolve(new Response(JSON.stringify(url.startsWith('/api/approvals') ? approvals : [])))
    }),
  )
  const client = new QueryClient()
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <Intercept />
      </MemoryRouter>
    </QueryClientProvider>,
  )
  await userEvent.click(screen.getByRole('tab', { name: /Approvals/ }))
  expect(await screen.findByText('/ws/scan.sh')).toBeInTheDocument()
  await userEvent.click((await screen.findAllByRole('button', { name: 'Approve...' }))[0])
  const dialog = await screen.findByRole('alertdialog')
  expect(within(dialog).getByText(command)).toBeInTheDocument()
  expect(within(dialog).getByText('destructive command')).toBeInTheDocument()
  expect(within(dialog).getByText('/ws/scan.sh')).toBeInTheDocument()
  expect(within(dialog).getByText('The command writes one of them.')).toBeInTheDocument()
  expect(screen.getAllByText(/Only one of them may run/)).toHaveLength(2)
  expect(within(dialog).getByRole('button', { name: 'Go back' })).toHaveFocus()
  expect(decided).toEqual([])
  await userEvent.click(within(dialog).getByRole('button', { name: 'Run this high-risk call' }))
  await waitFor(() => expect(decided).toEqual(['/api/approvals/a1/decide {"action":"approve"}']))
  await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull())

  await waitFor(() => expect(screen.getAllByRole('button', { name: 'Approve...' })[1]).toBeEnabled())
  await userEvent.click(screen.getAllByRole('button', { name: 'Approve...' })[1])
  const second = await screen.findByRole('alertdialog', { name: 'Approve this mcp__artex__add_task_scope call?' })
  expect(within(second).getByText('0.0.0.0/0')).toBeInTheDocument()
  expect(decided).toHaveLength(1)
  await userEvent.click(within(second).getByRole('button', { name: 'Approve' }))
  await waitFor(() => expect(decided[1]).toBe('/api/approvals/a2/decide {"action":"approve"}'))

  await waitFor(() => expect(screen.getAllByRole('button', { name: 'Approve...' })[0]).toBeEnabled())
  await userEvent.click(screen.getAllByRole('button', { name: 'Approve...' })[0])
  await screen.findByRole('alertdialog')
  approvals = approvals.map(a => ({ ...a, status: 'expired' }))
  await client.invalidateQueries()
  await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull())
  expect(decided).toHaveLength(2)

  await userEvent.click(screen.getByRole('button', { name: 'Show all of this mcp__artex__add_task_scope call' }))
  const past = await screen.findByRole('alertdialog')
  expect(within(past).getByText('0.0.0.0/0')).toBeInTheDocument()
  expect(within(past).queryByRole('button', { name: 'Approve' })).toBeNull()
  await userEvent.click(within(past).getByRole('button', { name: 'Close' }))
  expect(decided).toHaveLength(2)
})
