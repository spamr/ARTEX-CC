import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { CommandPalette } from '../../components/CommandPalette'
import Assets from '../Assets'
import Search from '../Search'

const reason = 'asset filter too large: it has 201 terms, and at most 200 are allowed'

beforeEach(() => {
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  Element.prototype.scrollIntoView = vi.fn()
  vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) =>
    Promise.resolve(
      /dsl=|q=/.test(String(input))
        ? new Response(JSON.stringify({ error: reason }), { status: 400 })
        : new Response('{"assets":[],"total":0}'),
    ),
  ))
})

afterEach(() => vi.unstubAllGlobals())

it.each([
  ['Assets', <Assets />, 'Search assets'],
  ['Search', <Search />, 'Search the engagement'],
  ['the command palette', <CommandPalette open onClose={() => {}} />, 'Search commands and content'],
])('%s says why a filter was refused', async (_, page, label) => {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter>{page}</MemoryRouter>
    </QueryClientProvider>,
  )
  await userEvent.type(screen.getByLabelText(label), 'too long')
  expect(await screen.findByText(content => content.includes(`${reason} (400)`))).toBeInTheDocument()
})
