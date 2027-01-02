import { describe, it, expect, vi, afterEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { Credential } from '../../lib/types'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const { toast } = await import('sonner')
const { default: Credentials } = await import('../Credentials')

const credentials: Credential[] = [
  { id: 1, domain: 'app.example', username: 'alice', password: 'readable' },
  { id: 2, domain: 'app.example', username: 'bob', password_error: 'cannot be decrypted: no key' },
]

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('Credentials', () => {
  it('shows why a password cannot be decrypted, without a reveal button', async () => {
    vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} })
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(new Response(JSON.stringify(credentials), { status: 200 }))))
    render(
      <QueryClientProvider client={new QueryClient()}>
        <Credentials />
      </QueryClientProvider>,
    )
    expect(await screen.findByText('cannot be decrypted: no key')).toBeInTheDocument()
    expect(screen.getAllByTitle('Show password')).toHaveLength(1)
  })

  it('does not claim a password was copied when the browser refused', async () => {
    vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} })
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(new Response(JSON.stringify(credentials), { status: 200 }))))
    vi.stubGlobal('navigator', { clipboard: { writeText: () => Promise.reject(new Error('denied')) } })
    document.execCommand = () => false
    render(
      <QueryClientProvider client={new QueryClient()}>
        <Credentials />
      </QueryClientProvider>,
    )
    fireEvent.click(await screen.findByTitle('Copy password'))
    await waitFor(() => expect(toast.error).toHaveBeenCalledWith('Could not copy', expect.anything()))
    expect(toast.success).not.toHaveBeenCalled()
  })
})
