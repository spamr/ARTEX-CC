const CONTROL = /\p{Cc}/u

// Commands stay on one line and hold no control character: a shell reads a
// pasted one as a key. printf turns the escapes back into the bytes.
function printfFormat(s: string, special: RegExp) {
  const bytes = (c: string) => Array.from(new TextEncoder().encode(c), b => `\\${b.toString(8).padStart(3, '0')}`).join('')
  const names: Record<string, string> = { '\n': '\\n', '\r': '\\r', '\t': '\\t', '%': '%%', '\\': '\\\\' }
  return `'${s.replace(special, c => names[c] ?? bytes(c))}'`
}

// Inside "$(...)" everything but plain characters is escaped: bash 3.2, the
// bash and sh of macOS, does not see the single quotes there when it expands
// the history, so an exclamation mark or a quote would change the command.
export function quote(s: string) {
  if (CONTROL.test(s)) return `"$(printf ${printfFormat(s, /^-|[^\w :.,/=-]/gu)})"`
  return `'${s.replaceAll("'", "'\\''")}'`
}

// Longer arguments fail on Linux.
const MAX_ARGUMENT = 100_000

const TRUNCATED = /\n…\[truncated\] (?:@blob|rest not stored,) sha256:[0-9a-f]{64} \(len=\d+\)$/

// Writes a recorded request as a curl command for POSIX shells, or says why
// that is not possible.
export function buildCurl({ url, request }: { url: string; request: string }): { command: string } | { error: string } {
  const end = /\r?\n\r?\n/.exec(request)
  const head = end ? request.slice(0, end.index) : request
  const body = end ? request.slice(end.index + end[0].length) : ''
  const [line, ...lines] = head.split(/\r?\n/)
  const [, method, target] = /^(\S+) (.*?)( HTTP\/\S+)? *$/s.exec(line) ?? []
  const [, tls, authority] = /^(?:http|ws)(s?):\/\/(?:[^/?#]*@)?([^/?#@]+)/i.exec(url) ?? []
  if (!method || !target || !authority || method === 'CONNECT') return { error: 'curl cannot send this request' }
  if (lines.includes('[original request unavailable]')) return { error: 'the original request was not recorded' }
  if (/\uFFFD/.test(head + url)) return { error: 'its address or headers hold bytes that are not text' }

  const headers = lines.flatMap(l => {
    const [, name, value] = /^([\w!#$%&'*+.^`|~-]+): ?(.*)$/s.exec(l) ?? []
    return name ? [{ name, value: /^[\t-\r ]*$/.test(value) ? '' : value }] : []
  })
  const header = (name: string) => headers.find(h => h.name.toLowerCase() === name)?.value
  const size = new TextEncoder().encode(body).length
  const length = header('content-length')
  if (/\uFFFD/.test(body)) return { error: 'its body holds bytes that are not text' }
  if (TRUNCATED.test(body) || (length !== undefined && Number(length) !== size)) return { error: 'its body is not shown in full' }

  const scheme = `http${tls.toLowerCase()}`
  const args = method === 'HEAD' && !body ? ['--head'] : [`-X ${quote(method)}`]
  // curl drops an empty query and what follows a #.
  if (/^\/[^#\s\p{Cc}]*(?<!\?)$/u.test(target)) args.push(quote(`${scheme}://${authority}${target}`))
  else args.push(quote(`${scheme}://${authority}/`), `--request-target ${quote(target)}`)
  args.push('--globoff --path-as-is')

  const sentHost = authority.replace(tls ? /:443$/ : /:80$/, '')
  for (const { name, value } of headers) {
    const n = name.toLowerCase()
    if ((n === 'host' && value === sentHost) || (n === 'content-length' && body)) continue
    args.push(`-H ${quote(value ? `${name}: ${value}` : `${name};`)}`)
  }
  // Headers curl adds by itself.
  const added = ['User-Agent', 'Accept', ...(body ? ['Content-Type'] : []), ...(size > 1024 ? ['Expect'] : [])]
  for (const name of added) if (header(name.toLowerCase()) === undefined) args.push(`-H '${name}:'`)

  if (!body) return { command: `curl ${args.join(' ')}` }
  if (CONTROL.test(body) || size > MAX_ARGUMENT) {
    return { command: `printf ${printfFormat(body, /^-|['%\\]|\p{Cc}/gu)} | curl ${args.join(' ')} --data-binary @-` }
  }
  return { command: `curl ${args.join(' ')} --data-raw ${quote(body)}` }
}
