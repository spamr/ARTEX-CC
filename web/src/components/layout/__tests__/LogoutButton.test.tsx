import { afterEach, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { LogoutButton } from '../LogoutButton'

const toastError = vi.hoisted(() => vi.fn())
vi.mock('sonner', () => ({ toast: { error: toastError } }))

afterEach(() => {
  vi.unstubAllGlobals()
  toastError.mockClear()
})

function show(authRequired: boolean, logoutResponse = new Response('{"ok":true}')) {
  const fetch = vi.fn((url: string) =>
    Promise.resolve(
      url === '/api/auth/status'
        ? new Response(JSON.stringify({ initialized: true, auth_required: authRequired }))
        : logoutResponse,
    ),
  )
  const assign = vi.fn()
  vi.stubGlobal('fetch', fetch)
  vi.stubGlobal('location', { assign })
  render(
    <QueryClientProvider client={new QueryClient()}>
      <LogoutButton />
    </QueryClientProvider>,
  )
  return { fetch, assign }
}

it('ends the session and opens the login page', async () => {
  const { fetch, assign } = show(true)
  await userEvent.click(await screen.findByRole('button', { name: 'Log out' }))
  await waitFor(() => expect(assign).toHaveBeenCalledWith('/login'))
  expect(fetch).toHaveBeenCalledWith('/api/auth/logout', expect.objectContaining({ method: 'POST' }))
})

it('stays and says so when the server did not end the session', async () => {
  const { assign } = show(true, new Response('{"error":"disk full"}', { status: 500 }))
  await userEvent.click(await screen.findByRole('button', { name: 'Log out' }))
  await waitFor(() => expect(toastError).toHaveBeenCalledWith('Logging out failed: disk full'))
  expect(assign).not.toHaveBeenCalled()
})

it('is absent when login is off', async () => {
  const { fetch } = show(false)
  await waitFor(() => expect(fetch).toHaveBeenCalled())
  await new Promise(r => setTimeout(r, 20))
  expect(screen.queryByRole('button')).not.toBeInTheDocument()
})
