// @vitest-environment node
/// <reference types="node" />
import { execFileSync, spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { buildCurl } from '../curl'

interface Recorded {
  method?: string
  target?: string
  headers?: [string, string][]
  body?: string
}

const ORIGIN = 'http://app.example:8080'

function recorded({ method = 'POST', target = '/a', headers = [], body = '' }: Recorded) {
  const all: [string, string][] = [['Host', 'app.example:8080'], ...headers]
  if (body) all.push(['Content-Length', String(Buffer.byteLength(body))])
  return `${method} ${target} HTTP/1.1\n${all.map(([k, v]) => `${k}: ${v}\n`).join('')}\n${body}`
}

let dir: string
let secret: string
let marker: string

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'artex-curl-'))
  secret = join(dir, 'secret')
  marker = join(dir, 'ran')
  writeFileSync(secret, 'x: SECRET')
  // Prints its arguments, each ended by a NUL, and keeps its standard input.
  writeFileSync(join(dir, 'curl'), `#!/bin/sh\nfor a; do printf '%s\\0' "$a"; done\ncase "$*" in *--data-binary*) cat >"$STDIN" ;; esac\n`)
  chmodSync(join(dir, 'curl'), 0o755)
})

afterAll(() => rmSync(dir, { recursive: true, force: true }))

// bash is version 3.2 on macOS; elsewhere, put one on the PATH as bash3.2.
const shells = ['sh', 'bash', 'bash3.2', 'zsh', 'dash'].filter(s => spawnSync(s, ['-c', ':']).status === 0)

// What curl sends for the arguments the shell gives it.
function sent(shell: string, command: string) {
  // Scripts expand the history like an interactive shell when told to.
  const history = shell.startsWith('bash') ? 'set -o history -o histexpand\n' : ''
  writeFileSync(join(dir, 'command'), `${history}${command}\n`)
  const out = execFileSync(shell, [join(dir, 'command')], { env: { PATH: `${dir}:${process.env.PATH}`, STDIN: join(dir, 'stdin') }, input: '' }).toString()
  const args = out.split('\0').slice(0, -1)
  const req = { method: '', target: '', headers: [] as [string, string][], body: '' }
  while (args.length) {
    const a = args.shift()!
    if (a === '-X') req.method = args.shift()!
    else if (a === '--head') req.method = 'HEAD'
    else if (a === '--request-target') req.target = args.shift()!
    else if (a === '--globoff' || a === '--path-as-is') continue
    else if (a === '--data-raw') req.body = args.shift()!
    else if (a === '--data-binary') {
      expect(args.shift()).toBe('@-')
      req.body = readFileSync(join(dir, 'stdin'), 'utf8')
    } else if (a === '-H') {
      const h = args.shift()!
      expect(h).not.toMatch(/^@/)
      const m = /^([^:;]+)(?:;|: (.*))$/s.exec(h)
      if (m) req.headers.push([m[1], m[2] ?? ''])
      else expect(h).toMatch(/^(User-Agent|Accept|Content-Type|Expect):$/)
    } else {
      expect(a.startsWith(ORIGIN)).toBe(true)
      req.target ||= a.slice(ORIGIN.length)
    }
  }
  return req
}

const cases: Record<string, Recorded> = {
  'an ordinary form': { target: '/login?next=%2F', headers: [['Cookie', 'a=b; c=d'], ['Content-Type', 'application/x-www-form-urlencoded']], body: 'user=a&pass=b%20c' },
  'JSON over several lines': { headers: [['Content-Type', 'application/json']], body: '{\n\t"a": "100%\\n",\n  "é": 1\n}\n' },
  'a multipart body': { headers: [['Content-Type', 'multipart/form-data; boundary=x']], body: '--x\r\nContent-Disposition: form-data; name="f"\r\n\r\n1\r\n--x--\r\n' },
  'a pipe in the method': { method: 'a|sh$IFS-c', target: '/1;touch$IFS$MARKER;true' },
  'quotes in path and header': { method: 'a|eval', target: "/2;touch$IFS$MARKER;true$IFS'", headers: [['X-Zz', "'"]] },
  'a body line that starts with @': { body: 'user=a\n@$SECRET\n@/sys/devices/pci0000:00/../x' },
  'a body that starts with @': { body: '@$SECRET' },
  'a body that starts with an empty line': { body: '\r\n\r\n@$SECRET' },
  'control characters in the body': { body: "a: '\x7f;touch $MARKER;echo \\\x03\x04\x1b[201~\x00\x9b1" },
  'control characters in a header': { method: 'GET', headers: [['X-A', "b\tc\x7f\x1b[201~'%s\\1"]] },
  'a tab and history expansions in a header': { method: 'GET', target: '/1;touch$IFS$MARKER;', headers: [['X-V', 'a\t!#:3'], ['X-W', '!#:3 "!!"']] },
  'a tab and quotes in a header': { method: 'GET', target: '/1;touch$IFS$MARKER;', headers: [['X-V', 'a\t")\'({`\\#é'], ['X-W', '!#:3']] },
  'a header that ends in a no-break space': { method: 'GET', headers: [['X-N', 'a\u00A0']] },
  'an option as method and body': { method: '-o', body: '-K$SECRET' },
  'printf directives': { body: "-%s%n\\101\\\\\n1'2\r3" },
  'expansions': { target: '/$HOME/`id`?a=$(id)&b=!!&c=~&d={1,2}[1-9]', headers: [['X-B', '$(id) `id` !! \\'], ['X-Empty', '']], body: '!! $(touch $MARKER) `id` \\' },
  'a target curl would change': { method: 'GET', target: '/a?b=c#d' },
  'an empty query': { method: 'GET', target: '/a?' },
  'a target without a path': { method: 'OPTIONS', target: '*' },
  'dot segments': { method: 'GET', target: '/a/../../b/./c' },
  'the same header twice': { method: 'GET', headers: [['X-C', '1'], ['X-C', '2']] },
  'HEAD': { method: 'HEAD' },
  'a body too long for an argument': { body: 'a'.repeat(200_000) },
}

describe('buildCurl', () => {
  describe.each(shells)('in %s', shell => {
    it.each(Object.entries(cases))('sends %s as recorded', (_, raw) => {
      rmSync(marker, { force: true })
      const fill = (s: string) => s.replaceAll('$SECRET', secret).replaceAll('$MARKER', marker)
      const { method = 'POST', target = '/a', headers = [], body = '' } = raw
      const want = { method, target: fill(target), headers, body: fill(body) }
      const curl = buildCurl({ url: `${ORIGIN}/ignored`, request: recorded(want) })
      if ('error' in curl) throw new Error(curl.error)
      expect(curl.command).not.toMatch(/\p{Cc}/u)
      expect(sent(shell, curl.command)).toEqual(want)
      expect(existsSync(marker)).toBe(false)
    })
  })

  it('leaves nothing but plain characters in a command substitution', () => {
    const all = Array.from({ length: 0x250 }, (_, i) => String.fromCharCode(i)).join('').replace('\n', '')
    const curl = buildCurl({ url: ORIGIN, request: `GET / HTTP/1.1\nX-V: ${all}\n\n` })
    if ('error' in curl) throw new Error(curl.error)
    expect(/"\$\(printf '(.*?)'\)"/.exec(curl.command)![1]).toMatch(/^X-V: [\w :.,/=\\%-]+$/)
  })

  it('takes the scheme and host from the recorded address', () => {
    const at = (url: string, host: string) => buildCurl({ url, request: `GET /x HTTP/2.0\nHost: ${host}\nUser-Agent: a\nAccept: b\n\n` })
    expect(at('https://u:p@app.example/x', 'app.example')).toEqual({
      command: "curl -X 'GET' 'https://app.example/x' --globoff --path-as-is -H 'User-Agent: a' -H 'Accept: b'",
    })
    expect(at('http://10.0.0.1/x', 'admin.example')).toEqual({
      command: "curl -X 'GET' 'http://10.0.0.1/x' --globoff --path-as-is -H 'Host: admin.example' -H 'User-Agent: a' -H 'Accept: b'",
    })
    expect(at('wss://app.example/x', 'app.example')).toMatchObject({ command: expect.stringContaining("'https://app.example/x'") })
  })

  it('leaves out header lines no request can have', () => {
    const curl = buildCurl({ url: ORIGIN, request: 'GET / HTTP/1.1\n@/etc/passwd: x\n: y\nX: 1\n\n' })
    expect(curl).toMatchObject({ command: expect.not.stringMatching(/passwd|y/) })
  })

  it('keeps the length of an empty body', () => {
    const curl = buildCurl({ url: ORIGIN, request: 'POST / HTTP/1.1\nContent-Length: 0\n\n' })
    expect(curl).toMatchObject({ command: expect.stringContaining("-H 'Content-Length: 0'") })
  })

  it.each([
    ['not text', 'POST / HTTP/1.1\n\n\uFFFD'],
    ['in full', `POST / HTTP/1.1\n\nabc\n…[truncated] @blob sha256:${'0'.repeat(64)} (len=300000)`],
    ['in full', `POST / HTTP/1.1\n\nabc\n…[truncated] rest not stored, sha256:${'0'.repeat(64)} (len=300000)`],
    ['in full', 'POST / HTTP/1.1\nContent-Length: 5\n\nabc'],
    ['address or headers', 'GET / HTTP/1.1\nX: \uFFFD\n\n'],
    ['not recorded', 'GET / HTTP/1.1\nHost: a\n[original request unavailable]\n\n'],
    ['cannot send', 'CONNECT a:443 HTTP/1.1\n\n'],
    ['cannot send', ''],
  ])('says %s instead of giving a wrong command', (why, request) => {
    expect(buildCurl({ url: ORIGIN, request })).toEqual({ error: expect.stringContaining(why) })
  })
})
