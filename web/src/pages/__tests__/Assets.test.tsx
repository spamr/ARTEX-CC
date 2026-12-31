import { afterEach, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import Assets from '../Assets'

afterEach(() => {
  vi.unstubAllGlobals()
})

it('indents ordinary values of an asset and writes deep ones on one line', async () => {
  const deep = '['.repeat(1000) + ']'.repeat(1000)
  const asset = { id: 7, type: 'app', label: 'shop', data: { small: { a: [1] }, deep: JSON.parse(deep) } }
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} unobserve() {} })
  vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
    const url = String(input)
    const body = url.endsWith('/assets/7') ? asset : url.includes('/findings') ? [] : { assets: [asset], total: 1 }
    return Promise.resolve(new Response(JSON.stringify(body)))
  }))
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter initialEntries={['/assets?id=7']}>
        <Assets />
      </MemoryRouter>
    </QueryClientProvider>,
  )
  const value = async (name: string) => (await screen.findByText(name)).nextElementSibling!.textContent
  expect(await value('small')).toBe(JSON.stringify({ a: [1] }, null, 2))
  expect(await value('deep')).toBe(deep)
})
