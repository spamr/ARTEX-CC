import { afterEach, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const { toast } = await import('sonner')
const { default: Workspace } = await import('../Workspace')

afterEach(() => {
  vi.unstubAllGlobals()
})

it('creates a file without replacing one that has its name', async () => {
  const taken = 'a file or folder with this name already exists'
  const fetchMock = vi.fn((_input: RequestInfo | URL, init?: RequestInit) =>
    Promise.resolve(
      init?.method === 'PUT'
        ? new Response(JSON.stringify({ error: taken }), { status: 409 })
        : new Response('[]', { status: 200 }),
    ),
  )
  vi.stubGlobal('fetch', fetchMock)
  const user = userEvent.setup()
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <Workspace />
      </MemoryRouter>
    </QueryClientProvider>,
  )
  await user.click(await screen.findByRole('button', { name: 'New file' }))
  await user.type(screen.getByLabelText('Name'), 'notes.txt')
  await user.click(screen.getByRole('button', { name: 'Create' }))

  await waitFor(() => expect(toast.error).toHaveBeenCalledWith(taken))
  const put = fetchMock.mock.calls.find(([, init]) => init?.method === 'PUT')
  expect(put?.[0]).toBe('/api/workspace/file?path=notes.txt&create=1')
  expect(screen.getByLabelText('Name')).toHaveValue('notes.txt')
})
