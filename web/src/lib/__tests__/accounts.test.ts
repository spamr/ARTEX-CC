import { describe, it, expect } from 'vitest'
import { terminalSignIn } from '../api/accounts'

describe('terminalSignIn', () => {
  it.each([
    ['/srv/pentest', '/srv/pentest'],
    ['/srv/my data', "'/srv/my data'"],
    ["/srv/it's $HOME", "'/srv/it'\\''s $HOME'"],
    ['/srv/a;b', "'/srv/a;b'"],
    ['C:\\Users\\op\\pentest', 'C:\\Users\\op\\pentest'],
    ['C:\\my data', '"C:\\my data"'],
    ['\\\\nas\\my data', '"\\\\nas\\my data"'],
  ])('writes %s as one argument', (dir, argument) => {
    expect(terminalSignIn(dir)).toBe(`artex-cc claude-account add "Work" --data ${argument}`)
  })
})
