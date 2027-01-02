import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'

const slowPage = vi.hoisted(() => {
  let arrive = () => {}
  const loaded = new Promise<void>(resolve => { arrive = resolve })
  return { loaded, arrive: () => arrive() }
})

vi.mock('../hooks/useSSE', () => ({ useSSE: () => {} }))
vi.mock('../pages/Dashboard', () => ({ Dashboard: () => <p>Dashboard page</p> }))
vi.mock('../pages/Intercept', () => ({ default: () => <p>Intercept page</p> }))
vi.mock('../pages/Traffic', async () => {
  await slowPage.loaded
  return { default: () => <p>Traffic page</p> }
})

const { default: App } = await import('../App')

let waiting = 0

beforeEach(() => {
  waiting = 0
  Element.prototype.scrollIntoView = vi.fn()
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  vi.stubGlobal('matchMedia', () => ({ matches: true, addEventListener() {}, removeEventListener() {} }))
  vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) =>
    Promise.resolve(new Response(String(input).endsWith('/approvals/count') ? JSON.stringify({ pending: waiting }) : 'null', { status: 200 })),
  ))
})

afterEach(() => {
  vi.unstubAllGlobals()
})

function open() {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

const palette = () => screen.findByPlaceholderText('Search findings, assets, nodes...')

it('keeps the command palette open when a page that loaded slowly appears', async () => {
  open()
  await userEvent.click(await screen.findByRole('link', { name: 'Traffic' }))
  await userEvent.click(screen.getByRole('button', { name: 'Open command palette' }))
  await userEvent.type(await palette(), 'find')
  act(() => slowPage.arrive())
  await screen.findByText('Traffic page')
  expect(await palette()).toHaveValue('find')
})

it('closes the command palette when the approval toast leads away', async () => {
  waiting = 1
  open()
  const view = await screen.findByRole('button', { name: 'View' })
  await userEvent.click(screen.getByRole('button', { name: 'Open command palette' }))
  await palette()
  // index.css, which is not loaded here, lets the toast take the click.
  await userEvent.setup({ pointerEventsCheck: 0 }).click(view)
  expect(await screen.findByText('Intercept page')).toBeInTheDocument()
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
})
