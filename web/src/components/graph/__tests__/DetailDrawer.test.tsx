import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import type { GraphNode } from '../../../lib/types'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const { toast } = await import('sonner')
const { DetailDrawer } = await import('../DetailDrawer')

function renderDrawer(node: GraphNode) {
  const client = new QueryClient()
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <DetailDrawer node={node} edges={[]} allNodes={[node]} onClose={() => {}} onSelectNode={() => {}} />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('DetailDrawer reopen', () => {
  it('offers reopen only for done or stopped intents and met or waived goals, and waive only for open goals', () => {
    const cases: [GraphNode, boolean, boolean?][] = [
      [{ id: 1, kind: 'intent', state: 'done', payload: {} }, true],
      [{ id: 2, kind: 'intent', state: 'stopped', payload: {} }, true],
      [{ id: 3, kind: 'goal', state: 'met', payload: {} }, true],
      [{ id: 4, kind: 'intent', state: 'open', payload: {} }, false],
      [{ id: 5, kind: 'goal', state: 'open', payload: {} }, false, true],
      [{ id: 7, kind: 'goal', state: 'abandoned', payload: {} }, true],
      [{ id: 6, kind: 'fact', state: 'confirmed', payload: {} }, false],
    ]
    for (const [node, shown, waive = false] of cases) {
      const { unmount } = renderDrawer(node)
      expect(!!screen.queryByRole('button', { name: 'Reopen' }), `node ${node.id}`).toBe(shown)
      expect(!!screen.queryByRole('button', { name: 'Waive' }), `node ${node.id}`).toBe(waive)
      unmount()
    }
  })

  it('posts the reason and requires one', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ id: 7, kind: 'intent', reopened_goals: [9] }), { status: 200 }),
    )
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()
    renderDrawer({ id: 7, kind: 'intent', state: 'done', payload: { result: 'nothing' } })

    await user.click(screen.getByRole('button', { name: 'Reopen' }))
    const dialog = await screen.findByRole('dialog')
    const submit = within(dialog).getByRole('button', { name: 'Reopen' })
    expect(submit).toBeDisabled()

    await user.type(within(dialog).getByLabelText('Reason'), 'missed the second form')
    await user.click(submit)

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1))
    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe('/api/nodes/7/reopen')
    expect(init.method).toBe('POST')
    expect(JSON.parse(init.body)).toEqual({ reason: 'missed the second form' })
  })

  it('waives an open goal, also when the page learns of it before the answer arrives', async () => {
    let answer: (res: Response) => void = () => {}
    const fetchMock = vi.fn(() => new Promise<Response>((resolve) => { answer = resolve }))
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()
    const client = new QueryClient()
    const drawer = (state: string) => {
      const node: GraphNode = { id: 5, kind: 'goal', state, payload: {} }
      return (
        <QueryClientProvider client={client}>
          <MemoryRouter>
            <DetailDrawer node={node} edges={[]} allNodes={[node]} onClose={() => {}} onSelectNode={() => {}} />
          </MemoryRouter>
        </QueryClientProvider>
      )
    }
    const { rerender } = render(drawer('open'))
    await user.click(screen.getByRole('button', { name: 'Waive' }))
    await user.type(within(await screen.findByRole('dialog')).getByLabelText('Reason'), ' withdrawn ')
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Waive' }))
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/nodes/5/waive', expect.objectContaining({ method: 'POST', body: '{"reason":"withdrawn"}' })))

    rerender(drawer('abandoned'))
    expect(screen.getByRole('dialog')).toHaveTextContent('Waive goal #5?')
    answer(new Response('{"id":5}', { status: 200 }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(toast.success).toHaveBeenCalledWith('Goal #5 waived')
    expect(screen.getByText('Waived')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Reopen' }))
    expect(await screen.findByRole('dialog')).toHaveTextContent('Reopen goal #5?')
    expect(screen.getByLabelText('Reason')).toHaveValue('')
  })

  it('does not carry an abandoned reason to another node', async () => {
    const user = userEvent.setup()
    const client = new QueryClient()
    const drawer = (node: GraphNode) => (
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <DetailDrawer node={node} edges={[]} allNodes={[node]} onClose={() => {}} onSelectNode={() => {}} />
        </MemoryRouter>
      </QueryClientProvider>
    )
    const { rerender } = render(drawer({ id: 1, kind: 'intent', state: 'done', payload: {} }))
    await user.click(screen.getByRole('button', { name: 'Reopen' }))
    await user.type(within(await screen.findByRole('dialog')).getByLabelText('Reason'), 'half typed')
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())

    rerender(drawer({ id: 2, kind: 'intent', state: 'done', payload: {} }))
    await user.click(screen.getByRole('button', { name: 'Reopen' }))
    expect(within(await screen.findByRole('dialog')).getByLabelText('Reason')).toHaveValue('')
  })

  it('shows a finding node location as its endpoint', () => {
    renderDrawer({ id: 9, kind: 'finding', state: 'confirmed', payload: { summary: 's', location: { method: 'GET', path: '/api/users/{id}', parameter: 'id' } } })
    expect(screen.getByText('endpoint')).toBeInTheDocument()
    expect(screen.getByText('GET /api/users/{id} (parameter id)')).toBeInTheDocument()
    expect(screen.queryByText('location')).not.toBeInTheDocument()
  })

  it('shows no endpoint for a finding node without a location', () => {
    renderDrawer({ id: 10, kind: 'finding', state: 'confirmed', payload: { summary: 's' } })
    expect(screen.queryByText('endpoint')).not.toBeInTheDocument()
  })

  it('marks a superseded fact', () => {
    renderDrawer({ id: 8, kind: 'fact', state: 'confirmed', payload: { text: 'f', superseded_by_reopen: 7 } })
    expect(screen.getByText(/Superseded: intent #7 was reopened/)).toBeInTheDocument()
  })
})

describe('DetailDrawer values', () => {
  it('indents ordinary values and writes deep ones on one line', () => {
    const deep = '['.repeat(1000) + ']'.repeat(1000)
    renderDrawer({ id: 1, kind: 'fact', state: 'open', payload: { small: { a: [1] }, deep: JSON.parse(deep) } })
    expect(screen.getByText('small').nextElementSibling!.textContent).toBe(JSON.stringify({ a: [1] }, null, 2))
    expect(screen.getByText('deep').nextElementSibling!.textContent).toBe(deep)
  })
})
