import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const { toast } = await import('sonner')
const { default: Mcp } = await import('../Mcp')

const posts = vi.fn()

beforeEach(async () => {
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} })
  vi.stubGlobal('fetch', vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === 'POST') posts(JSON.parse(init.body as string))
    return Promise.resolve(new Response(init?.method === 'POST' ? '{"name":"files"}' : '[]', { status: 200 }))
  }))
  render(
    <QueryClientProvider client={new QueryClient()}>
      <Mcp />
    </QueryClientProvider>,
  )
  await userEvent.click(screen.getByRole('button', { name: 'Add server' }))
  fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'files' } })
  fireEvent.change(screen.getByLabelText('Command'), { target: { value: 'npx' } })
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.clearAllMocks()
})

it('takes one argument per line, with its spaces', async () => {
  fireEvent.change(screen.getByLabelText('Arguments'), { target: { value: '--dir\n/my path\n\n' } })
  fireEvent.change(screen.getByLabelText('Environment variables'), { target: { value: 'A=1\n\nB = x=y' } })
  await userEvent.click(screen.getByRole('button', { name: 'Add' }))
  await waitFor(() => expect(posts).toHaveBeenCalled())
  expect(posts.mock.calls[0][0]).toMatchObject({ command: 'npx', args: ['--dir', '/my path'], env: { A: '1', B: 'x=y' } })
})

it.each(['TOKEN secret', '=secret', 'export TOKEN=secret'])('names the environment line it cannot read: %s', async line => {
  fireEvent.change(screen.getByLabelText('Environment variables'), { target: { value: `A=1\n${line}` } })
  await userEvent.click(screen.getByRole('button', { name: 'Add' }))
  await waitFor(() => expect(toast.error).toHaveBeenCalledWith('Environment variables, line 2: expected KEY=value'))
  expect(posts).not.toHaveBeenCalled()
})
