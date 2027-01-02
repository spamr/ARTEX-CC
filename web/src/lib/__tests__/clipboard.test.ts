import { afterEach, expect, it, vi } from 'vitest'

vi.mock('sonner', () => ({ toast: { error: vi.fn() } }))

const { toast } = await import('sonner')
const { copyText } = await import('../clipboard')

// jsdom has no execCommand; a browser fires the copy event from it.
function stubExecCommand(allowed: boolean) {
  const copied: string[] = []
  document.execCommand = vi.fn(() => {
    if (!allowed) return false
    const event = Object.assign(new Event('copy', { cancelable: true }), {
      clipboardData: { setData: (_type: string, text: string) => copied.push(text) },
    })
    document.dispatchEvent(event)
    return event.defaultPrevented
  })
  return copied
}

afterEach(() => {
  vi.unstubAllGlobals()
  vi.clearAllMocks()
})

it('copies without the clipboard API, which plain HTTP does not have', async () => {
  vi.stubGlobal('navigator', {})
  const copied = stubExecCommand(true)
  expect(await copyText('a\n  b')).toBe(true)
  expect(copied).toEqual(['a\n  b'])
  expect(document.body.childElementCount).toBe(0)
  document.dispatchEvent(new Event('copy'))
  expect(copied).toHaveLength(1)
  expect(toast.error).not.toHaveBeenCalled()
})

it('says so when the browser refuses both ways', async () => {
  vi.stubGlobal('navigator', { clipboard: { writeText: () => Promise.reject(new Error('denied')) } })
  stubExecCommand(false)
  expect(await copyText('x')).toBe(false)
  expect(toast.error).toHaveBeenCalledWith('Could not copy', expect.anything())
  expect(document.body.childElementCount).toBe(0)
})
