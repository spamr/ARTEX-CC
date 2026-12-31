import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ApprovalFiles } from '../ApprovalFiles'
import { visibleText } from '../../lib/call-text'

afterEach(() => vi.unstubAllGlobals())

const files = [
  { path: '/ws/scan.sh', size: 70000, sha256: 'ab12cd34ef567890' },
  { path: '/ws/tool', size: 5, sha256: 'ffff' },
  { path: '/ws/a\n\tb\u{202E}.sh', size: 5, sha256: 'eeee' },
  { path: '/ws/big', note: 'larger than 1 MiB, content not checked' },
]

function renderFiles(pending: boolean, notes?: string[], sameName?: boolean) {
  const fetchMock = vi.fn((_url: string) =>
    Promise.resolve(new Response(JSON.stringify([{ path: '/ws/scan.sh', text: '<img src=x>\n# \u{202E}evil\n', truncated: true }]), { status: 200 })),
  )
  vi.stubGlobal('fetch', fetchMock)
  const { container } = render(
    <QueryClientProvider client={new QueryClient()}>
      <ApprovalFiles id="a1" files={files} notes={notes} sameName={sameName} pending={pending} />
    </QueryClientProvider>,
  )
  return { container, fetchMock }
}

describe('ApprovalFiles', () => {
  it('shows a file as marked, literal text on request', async () => {
    const { container, fetchMock } = renderFiles(true)
    expect(screen.getByText(/^The call is refused if one of these files has changed.*in ways ARTEX does not see/)).toBeInTheDocument()
    expect(screen.queryByText(/may not be the files that run/)).toBeNull()
    expect(screen.queryByText(/Only one of them may run/)).toBeNull()
    expect(screen.getByText('/ws/a<U+000A><U+0009>b<U+202E>.sh')).toBeInTheDocument()
    expect(screen.getByText('larger than 1 MiB, content not checked')).toBeInTheDocument()
    expect(fetchMock).not.toHaveBeenCalled()
    await userEvent.click(screen.getByRole('button', { name: /scan\.sh/ }))
    expect(await screen.findByLabelText('Content of /ws/scan.sh')).toHaveTextContent('<img src=x> # <U+202E>evil')
    expect(fetchMock.mock.calls[0][0]).toBe('/api/approvals/a1/files')
    expect(container.querySelector('img')).toBeNull()
    expect(screen.getByText(/Untrusted text.*Only the first 64\.0 KB of 68\.4 KB are shown/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /tool/ }))
    expect(screen.getByText(/binary file/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /big/ })).toBeDisabled()
  })

  it('says when other files may run', () => {
    renderFiles(true, ['The command writes one of them.'])
    expect(screen.getByText('These may not be the files that run.')).toBeInTheDocument()
    expect(screen.getByText('The command writes one of them.')).toBeInTheDocument()
  })

  it('says when only one of several files with one name may run', () => {
    renderFiles(true, undefined, true)
    expect(screen.getByText(/Only one of them may run/)).toBeInTheDocument()
    expect(screen.queryByText(/may not be the files that run/)).toBeNull()
  })

  it('names scripts it did not check, also when it checked no file', () => {
    const list = (files: { path: string }[] | undefined, pending: boolean) =>
      render(
        <QueryClientProvider client={new QueryClient()}>
          <ApprovalFiles id="a1" files={files} unread={['awk p\u{202E}.awk']} pending={pending} />
        </QueryClientProvider>,
      )
    const { unmount } = list(undefined, true)
    expect(screen.getByText('ARTEX did not check the script these run:')).toBeInTheDocument()
    expect(screen.getByText('awk p<U+202E>.awk')).toBeInTheDocument()
    expect(screen.queryByText('Files checked with this call')).toBeNull()
    unmount()
    list(undefined, false).unmount()
    expect(screen.queryByText(/did not check/)).toBeNull()
    list([{ path: '/ws/scan.sh' }], true)
    expect(screen.getByText('Files checked with this call')).toBeInTheDocument()
    expect(screen.getByText('awk p<U+202E>.awk')).toBeInTheDocument()
  })

  it('only lists the files once the call is decided', () => {
    renderFiles(false)
    expect(screen.getByText('Files checked with this call (4)')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /scan\.sh/ })).toBeDisabled()
  })
})

describe('visibleText', () => {
  it('writes out invisible and reordering characters', () => {
    expect(visibleText('a\u{202E}b\u{200B}c\td\ne\rf\u{001B}[0m\u{2028}\u{FE0F}')).toBe('a<U+202E>b<U+200B>c\td\ne<U+000D>f<U+001B>[0m<U+2028><U+FE0F>')
    expect(visibleText('é 漢 😀 \u{FFFD}')).toBe('é 漢 😀 \u{FFFD}')
  })
})
