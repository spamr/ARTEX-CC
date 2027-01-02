import remarkGfm from 'remark-gfm'
import remarkParse from 'remark-parse'
import { unified } from 'unified'
import { describe, it, expect } from 'vitest'
import { escapeInline, formatText, inlineCode, markdownToHtml } from '../markdown'
import { compareSeverity, generateFullReport, generateReport, goalLabel, goalsMet, sortBySeverity } from '../report'
import type { Nodes } from 'mdast'
import type { Activity, Asset, EngagementData, Finding } from '../types'

describe('generateFullReport', () => {
  it('handles activity entries the server sent without a summary', () => {
    const engagement: EngagementData = {
      task_id: 1,
      exploration_id: 1,
      description: '',
      goal: 'test',
      goals: [],
      open_intents: [],
      running_intents: [],
      recent_done_intents: [],
      done_intents_total: 0,
      frontier_open: 0,
      findings_total: 0,
      findings_dismissed: 0,
      findings_merged: 0,
      facts: 0,
      finding_list: [],
      recent_facts: [],
      coverage: {},
      task_credentials: [],
      hints: [],
    }
    const activity: Activity[] = [
      { id: 1, exploration_id: 1, kind: 'scan', created_at: '2026-01-01T00:00:00Z' },
      { id: 2, exploration_id: 1, kind: 'scan', summary: 'nmap | top ports', created_at: '2026-01-01T00:00:00Z' },
    ]
    const md = generateFullReport(engagement, [], [], activity)
    expect(md).toContain('| 2026-01-01 |  | scan | nmap \\| top ports |')
  })

  it('counts met goals and labels them by text', () => {
    const engagement = {
      task_id: 1, exploration_id: 1, description: '', goal: 'test',
      goals: [
        { id: 2, state: 'met', text: 'Domain admin', vulnclass: 'auth_bypass' },
        { id: 3, state: 'open', text: 'Read the HR share' },
        { id: 4, state: 'abandoned' },
        { id: 5, state: 'abandoned', text: 'Typo', waive_reason: 'withdrawn | see\nmail <b>' },
      ],
      open_intents: [], running_intents: [], recent_done_intents: [], done_intents_total: 0,
      frontier_open: 0, findings_total: 0, findings_dismissed: 0, findings_merged: 0, facts: 0,
      finding_list: [], recent_facts: [], coverage: {}, task_credentials: [], hints: [],
    } as unknown as EngagementData
    const md = generateFullReport(engagement, [], [], [])
    expect(md).toContain('| Goals met / total | 1 / 4 (2 waived) |')
    expect(md).toContain('| Domain admin | met |')
    expect(md).toContain('| Goal #4 | waived |')
    expect(md).toContain('| Typo | waived |\n\n- Typo (waived: withdrawn \\| see mail &lt;b>)\n')
    expect(md).not.toContain('Goal #4 (')
    expect(goalsMet([{ id: 1, state: 'met' }, { id: 2, state: 'open' }])).toBe('1 / 2')
  })

  it('labels goal nodes from their payload text', () => {
    expect(goalLabel({ id: 7, kind: 'goal', state: 'open', payload: { text: 'Pivot to the DMZ' } })).toBe('Pivot to the DMZ')
    expect(goalLabel({ id: 8, kind: 'goal', state: 'open', payload: {} })).toBe('Goal #8')
  })

  it('lists every hint with its state', () => {
    const engagement = {
      goals: [], open_intents: [], running_intents: [], recent_done_intents: [], finding_list: [], recent_facts: [],
      task_credentials: [], coverage: {}, done_intents_total: 0,
      hints: [
        { id: 1, kind: 'hint', state: 'active', payload: { text: 'Try the admin panel' } },
        { id: 2, kind: 'hint', state: 'consumed', payload: { text: 'Check backups', consumed_by: 'qa-alice', consumed_at: '2026-11-25T12:00:00Z', consume_note: 'queued intent 9' } },
        { id: 3, kind: 'hint', state: 'active', payload: { text: 'Old lead', expires_at: '2020-01-01T00:00:00Z' }, expired: true },
        { id: 4, kind: 'hint', state: 'active', payload: { text: 'Clock skew', expires_at: '2000-01-01T00:00:00Z' } },
      ],
    } as unknown as EngagementData
    const md = generateFullReport(engagement, [], [], [])
    expect(md).toContain('- Try the admin panel (active)')
    expect(md).toContain('- Check backups (consumed by qa-alice at 2026-11-25T12:00:00Z: queued intent 9)')
    expect(md).toContain('- Old lead (expired at 2020-01-01T00:00:00Z)')
    expect(md).toContain('- Clock skew (active)')
  })
})

describe('generateReport', () => {
  it('keeps a superseded finding and marks it', () => {
    const findings: Finding[] = [
      { id: 1, node_id: 11, vulnclass: 'xss', severity: 'high', summary: 'Reflected XSS', state: 'confirmed', status: 'confirmed', merged_into: 0, dismissed: false, dismiss_reason: '', superseded_by_reopen: 7 },
      { id: 2, node_id: 12, vulnclass: 'sqli', severity: 'low', summary: 'Blind SQLi', state: 'confirmed', status: 'confirmed', merged_into: 0, dismissed: false, dismiss_reason: '' },
    ]
    const md = generateReport(findings)
    expect(md).toContain('Reflected XSS')
    expect(md.match(/\*\*Superseded:\*\* intent #7 was reopened for a redo/g)).toHaveLength(1)
  })

  it('shows the endpoint of a finding that has one', () => {
    const findings: Finding[] = [
      { id: 1, node_id: 11, vulnclass: 'idor', severity: 'high', summary: 'IDOR', state: 'confirmed', status: 'pending', merged_into: 0, dismissed: false, dismiss_reason: '', location: { method: 'GET', path: '/api/users/{id}', parameter: 'id' } },
      { id: 2, node_id: 12, vulnclass: 'xss', severity: 'low', summary: 'XSS', state: 'confirmed', status: 'pending', merged_into: 0, dismissed: false, dismiss_reason: '' },
    ]
    const engagement = {
      goals: [], open_intents: [], running_intents: [], recent_done_intents: [], finding_list: [], recent_facts: [],
      task_credentials: [], coverage: {}, done_intents_total: 0, hints: [],
    } as unknown as EngagementData
    for (const md of [generateReport(findings), generateFullReport(engagement, findings, [], [])]) {
      expect(md.match(/- \*\*Endpoint:\*\* `GET \/api\/users\/\{id\} \(parameter id\)`\n/g)).toHaveLength(1)
      expect(md.match(/Endpoint/g)).toHaveLength(1)
    }
  })
})

describe('inlineCode', () => {
  it('fences text so it cannot close the span or leave its line', () => {
    expect(inlineCode('GET /search')).toBe('`GET /search`')
    expect(inlineCode('GET /a`b')).toBe('``GET /a`b``')
    expect(inlineCode('GET /a``b')).toBe('```GET /a``b```')
    expect(inlineCode('`q')).toBe('`` `q ``')
    expect(inlineCode('q`')).toBe('`` q` ``')
    expect(inlineCode(' GET\n\n## x\t /y ')).toBe('`GET ## x /y`')
  })

  it('keeps a hostile endpoint inside one code span in both reports', () => {
    const findings: Finding[] = [
      {
        id: 1, node_id: 11, vulnclass: 'xss', severity: 'high', summary: 'XSS', state: 'confirmed', status: 'pending', merged_into: 0, dismissed: false, dismiss_reason: '',
        location: { method: 'GET', path: '/a`b', parameter: 'q` <img src=x onerror=alert(1)> [click](http://evil.test)\n\n## injected' },
      },
    ]
    const engagement = {
      goals: [], open_intents: [], running_intents: [], recent_done_intents: [], finding_list: [], recent_facts: [],
      task_credentials: [], coverage: {}, done_intents_total: 0, hints: [],
    } as unknown as EngagementData
    const want = '- **Endpoint:** ``GET /a`b (parameter q` <img src=x onerror=alert(1)> [click](http://evil.test) ## injected)``\n'
    for (const md of [generateReport(findings), generateFullReport(engagement, findings, [], [])]) {
      expect(md).toContain(want)
      expect(md).not.toMatch(/^## injected/m)
      expect(md.match(/<img/g)).toHaveLength(1)
    }
  })
})

describe('severity sorting', () => {
  const finding = (id: number, severity: string): Finding =>
    ({ id, node_id: id, vulnclass: 'x', severity, summary: '', state: 'confirmed', status: 'confirmed', merged_into: 0, dismissed: false, dismiss_reason: '' }) as Finding

  it('ranks an unknown severity last', () => {
    const sorted = sortBySeverity([finding(1, 'bogus'), finding(2, 'low'), finding(3, 'critical')])
    expect(sorted.map(f => f.id)).toEqual([3, 2, 1])
  })

  it('keeps an unknown severity last when sorting descending', () => {
    const list = [finding(1, 'bogus'), finding(2, 'low'), finding(3, 'critical'), finding(4, 'info')]
    const sorted = [...list].sort((a, b) => compareSeverity(a.severity, b.severity, -1))
    expect(sorted.map(f => f.id)).toEqual([4, 2, 3, 1])
  })

  it('never compares NaN', () => {
    expect(compareSeverity('bogus', 'nope')).toBe(0)
    expect(compareSeverity('', 'info')).toBeGreaterThan(0)
  })
})

type MdNode = Nodes & { value?: string; children?: MdNode[]; position?: unknown }

// A viewer with GitHub's extensions, which also links bare URLs.
const viewer = unified().use(remarkParse).use(remarkGfm)
function parse(md: string): MdNode[] {
  const tree = JSON.stringify(viewer.parse(md), (key, value) => (key === 'position' ? undefined : value))
  return (JSON.parse(tree) as MdNode).children!
}

const all = (nodes: MdNode[]): MdNode[] => nodes.flatMap(n => [n, ...all(n.children ?? [])])
const typesOf = (nodes: MdNode[]) => all(nodes).map(n => n.type)
const textOf = (n: MdNode): string => n.value ?? (n.children ?? []).map(textOf).join('')
const values = (nodes: MdNode[], type: string) => all(nodes).filter(n => n.type === type).map(textOf)
// shape leaves out what the cells of a table hold.
const shape = (n: MdNode): unknown => [n.type, n.type === 'tableCell' ? [] : (n.children ?? []).map(shape)]

let seed = 1
const next = (n: number) => (seed = (seed * 48271) % 2147483647) % n
function combine(parts: string[], glue: string[]): string {
  let text = parts[next(parts.length)]
  for (let k = next(6); k >= 0; k--) text += glue[next(glue.length)] + parts[next(parts.length)]
  return text
}

const hostile = [
  '![s](http://203.0.113.9/s.png)', '[click](http://evil.test)', '[click]: http://evil.test', '![a][b]', '[b]', '<img src=http://evil.test/x>', '<b>', '</td>',
  '<!-- x', '<http://evil.test>', '<a@evil.test>', 'http://evil.test/![x](//evil.test/p.png)', 'HTTPS://evil.test', 'www.evil.test', 'a@evil.test', 'mailto:a@evil.test',
  '# one', '## two ##', '> # three', '- # four', '1. # five', '- - ###### six', '#\tseven', '===', '---', '- ---', '=', '```', '~~~', '~~x~~', '`', '``', '`a', '*x*', '**x**',
  '_x_', '__x__', '|', '\\|', '\\', '\\\\', '\\[x](y)', '\\`', '&lt;img&gt;', '&#33;', '&#x5b;x]', '[^1]', '[^1]: note', '[x]', '- [ ] todo', '    # code', '\t', ' ', '\n', '\r',
  '\n\n', '(', ')', '!', '[', ']', '<', '>', 'ordinary text', 'a|b@c|d', '`@`', '```http', '~~~\n', '> ', '>> x', '- ', '+ ', '1) ', '  - x', '***', '**', '*', '**[x](y)', '| - |', '|---|---|', ':-', 'x | y\n--- | ---\n`a\\|b` | c', '\n    ', '[^2]: ', '[b]: http://evil.test "t"', '[x]: <//evil.test>', '\n[b]: x\n', '![b]', '</script>', '<script>\nx', '<![CDATA[', '<?x', '`http://x`y`', '``@', '@\\|@',
]
const active = ['link', 'linkReference', 'definition', 'image', 'imageReference', 'html', 'footnoteReference', 'footnoteDefinition']
const markup = [...active, 'emphasis', 'delete', 'code', 'blockquote']

function reportsOf(short: string, long: { goal?: string; description?: string; summary?: string } = {}): string[] {
  const { goal = 'GOAL', description = 'DESCRIPTION', summary = 'SUMMARY' } = long
  const engagement = {
    goal, description, goals: [{ id: 1, state: 'open', text: short }], hints: [{ id: 2, kind: 'hint', state: 'consumed', payload: { text: short, consumed_by: short, consume_note: short } }],
    open_intents: [], running_intents: [], recent_done_intents: [], finding_list: [], recent_facts: [], task_credentials: [], coverage: { [short]: short }, done_intents_total: 0,
  } as unknown as EngagementData
  const finding = {
    id: 1, node_id: 11, vulnclass: short, severity: short, summary, state: 'open', status: short, merged_into: 0, dismissed: false, dismiss_reason: '', location: { method: 'GET', path: short },
  } as Finding
  const assets = [{ id: 7, type: short, label: short, data: {} }] as unknown as Asset[]
  const activity: Activity[] = [{ id: 1, exploration_id: 1, kind: short, tool: short, summary: `${short}.`, created_at: '2026-01-01T00:00:00Z' }]
  return [generateReport([finding], engagement), generateFullReport(engagement, [finding], assets, activity)]
}

const findingWith = (summary: string) =>
  ({ id: 1, node_id: 11, vulnclass: 'x', severity: 'high', summary, state: 'open', status: 'open', merged_into: 0, dismissed: false, dismiss_reason: '' }) as Finding

describe('short fields in the Markdown reports', () => {
  // Lists and headings with a URL hold a code span more, so only the kinds of
  // nodes at the top, the tables and the bold words are compared.
  const outline = (nodes: MdNode[]) => [nodes.map(n => (n.type === 'table' ? shape(n) : n.type)), values(nodes, 'strong')]
  const plain = reportsOf('x').map(md => outline(parse(md)))

  function check(text: string) {
    reportsOf(text).forEach((md, i) => {
      const nodes = parse(md)
      expect(typesOf(nodes).filter(t => markup.includes(t)), JSON.stringify(text)).toEqual([])
      expect(outline(nodes), JSON.stringify(text)).toEqual(plain[i])
    })
  }

  it('form no markup', () => {
    for (const text of hostile) check(`x ${text} y`)
    for (const text of hostile) if (text.trim()) check(text)
    for (let i = 0; i < 60; i++) check(`x${combine(hostile, ['', ' ', '\n'])}`)
  }, 60_000)

  it('are shown as they were written', () => {
    for (const text of hostile.filter(t => t.trim())) {
      expect(parse(`a ${escapeInline(text)} b`).map(textOf)).toEqual([`a ${text.trim().split(/\s+/).join(' ')} b`])
    }
  })

  it('stay readable', () => {
    for (const text of ['Reflected XSS in q, see issue #3 (CVE-2026-1234).', 'user_id 7 -> admin & 10.0.0.0/24; 50% of a/b?c=d', '密码 Käse "quoted" it\'s fine!']) {
      expect(escapeInline(text)).toBe(text)
    }
    expect(escapeInline('XSS <img src=x>')).toBe('XSS &lt;img src=x>')
    expect(escapeInline('See (https://app.example.com/a_b?c=1&d=2).')).toBe('See (`https://app.example.com/a_b?c=1&d=2`).')
    expect(escapeInline('a'.repeat(2000))).toBe('a'.repeat(2000))
    expect(escapeInline(`${'a'.repeat(1999)}\u{1F600}b`)).toBe(`${'a'.repeat(1999)}... (cut, 2002 characters in all)`)
  })
})

describe('longer texts in the Markdown reports', () => {
  // Everything around the text must read as it does around one plain word.
  function check(text: string) {
    for (const [field, word] of [['goal', 'Goal:x'], ['description', 'x'], ['summary', 'x']]) {
      const plain = reportsOf('y', { [field]: 'x' })
      reportsOf('y', { [field]: text }).forEach((md, i) => {
        const nodes = parse(md)
        const why = `${field} ${JSON.stringify(text)}`
        expect(typesOf(nodes).filter(t => active.includes(t)), why).toEqual([])
        const want = parse(plain[i])
        const at = want.findIndex(n => n.type === 'paragraph' && textOf(n).replace(' ', '') === word)
        if (at < 0) return expect(field).toBe('description')
        expect(nodes.slice(0, at).map(shape), why).toEqual(want.slice(0, at).map(shape))
        const after = want.slice(at + 1)
        expect(nodes.slice(-after.length), why).toEqual(after)
        const own = nodes.slice(at, -after.length)
        expect(own.length, why).toBeGreaterThan(0)
        expect(typesOf(own).filter(t => t === 'heading' || t === 'thematicBreak'), why).toEqual([])
      })
    }
  }

  it('cannot reach past their field', () => {
    for (const text of hostile) if (text.trim()) check(text)
    for (let i = 0; i < 60; i++) check(`x${combine(hostile, ['', ' ', '\n', '\n\n'])}`)
  }, 60_000)

  it('lose no words', () => {
    const words = (nodes: MdNode[]) => nodes.map(textOf).join(' ').match(/[a-z]+/g) ?? []
    for (const text of ['# one *two*', 'Three\n===', '<b>four</b> five', '<div>\nsix', '[seven](//eight.test "nine")', '![ten][]\n\n[ten]: //eleven.test', '[b]: twelve', 'x[^c]\n\n[^c]: thirteen']) {
      const shown = words(parse(formatText(text)))
      for (const word of text.match(/[a-z]+/g) ?? []) expect(shown, text).toContain(word)
    }
  })

  it('keep formatting that cannot harm as it was', () => {
    const benign = [
      '**bold**', '*it*', '~~old~~', '`a b`', '`` a`b ``', 'user_id', 'a < b & c', 'x * y', '#3', '1.5', 'C:\\dir', '**a *b* c**', '- one', '- two\n  - three', '1. first', '3) third', '> quote',
      '```http\nGET /a?b=<c> HTTP/1.1\nHost: x\n\n<b>&amp;[x](y)</b>\n```', '~~~\n```\n~~~', '    indented\n      more', '| a | b |\n|---|:-:|\n| `x\\|y` | **z** |', '- [x] done', 'line  \nbreak',
    ]
    let compared = 0
    for (let i = 0; i < 600; i++) {
      const text = combine(benign, [' ', '\n', '\n\n', '\n\n'])
      const before = parse(text)
      // Only the names of known languages stay.
      for (const n of all(before)) if (n.type === 'code' && n.lang !== 'http') Object.assign(n, { lang: null, meta: null })
      if (typesOf(before).some(t => [...active, 'heading', 'thematicBreak'].includes(t))) continue
      compared++
      expect(parse(formatText(text)), JSON.stringify(text)).toEqual(before)
    }
    expect(compared).toBeGreaterThan(200)
  }, 30_000)

  it('stay readable in the file', () => {
    for (const text of ['The `id` of user_id 7 is **not** checked, see #3 (CVE-2026-1234).', 'Steps:\n\n1. Log in\n2. Open the page\n\n```sh\ncurl -d \'a=*\' $HOST\n```']) {
      expect(formatText(text)).toBe(text)
    }
  })

  it('leave paths, names and escapes as they were written, in both reports', () => {
    const flat = (text: string) => text.replace(/\s+/g, ' ').trim()
    for (const text of [
      'Edit __init__.py and __main__.py', 'run __main__ now', 'path /_private_/x', 'P@ss_w*rd*!', '2*3*4', 'char *p, **q; int *r;', '~/a and ~/b',
      '\\\\fileserver\\share\\q.xlsx', 'C:\\Users\\bob\\_x_\\a.txt', 'C:\\Program Files\\*.dll and D:\\*.dll', 'DOMAIN\\user_name', "Payload: \\'; DROP TABLE x;-- -",
      "sed 's/\\(a\\)\\1/x/' f", 'JSON {"a":"x\\\\y"}', '^\\d+\\.\\d+$', 'Encoded &lt;b&gt; &#39; &amp;', '\\u003cb\\u003e', 'x \\', 'mail a@b.test at C:\\x\\*',
      'glob *.log and *.txt', '/tmp/*.log and /var/*.log', '/a/*/b/*/c', '**/*.js and src/**/x/**/y', '/*comment*/ x', 'a * b * c', 'x\n---\ny', 'x\n===',
    ]) {
      const md = formatText(text)
      expect(flat(parse(md).map(textOf).join(' ')), 'Markdown').toBe(flat(text))
      expect(flat(new DOMParser().parseFromString(markdownToHtml(md), 'text/html').body.textContent ?? ''), 'HTML').toBe(flat(text))
    }
    expect(formatText('a <b>x</b> 1 < 2 \\<i>')).toBe('a &lt;b>x&lt;/b> 1 < 2 \\\\&lt;i>')
    expect(formatText('curl a \\\n  -H b')).toBe('curl a \\\\\\\n-H b')
    expect(formatText('> \\\\srv\\a\n> \\\\srv\\b')).toBe('> \\\\\\srv\\a\n> \\\\\\srv\\b')
  })

  it('keep emphasis next to punctuation and in text without spaces', () => {
    for (const [text, marked] of [['**Host:** x', 'Host:'], ['(*a*), b', 'a'], ['**a**/**b**', 'ab'], ['密**码**密', '码'], ['_it_ is', 'it'], ['__two words__.', 'two words'], ['***x***', 'x']]) {
      expect(values(parse(formatText(text)), 'emphasis').concat(values(parse(formatText(text)), 'strong')).join('')).toContain(marked[0])
      expect(parse(formatText(text)).map(textOf).join('')).not.toMatch(/[*_]/)
    }
  })

  it('name only the languages viewers do not draw', () => {
    expect(formatText('```http\nx\n```')).toBe('```http\nx\n```')
    for (const lang of ['mermaid', 'math', 'geojson', 'http mermaid']) {
      const [code] = parse(formatText(`\`\`\`${lang}\nx\n\`\`\``)) as { type: string; lang?: string; meta?: string; value?: string }[]
      expect(code).toMatchObject({ type: 'code', lang: lang.startsWith('http') ? 'http' : null, meta: null, value: 'x' })
    }
  })

  it('take no long time, whatever they hold', () => {
    const fill = (one: string, n: number) => one.repeat(Math.floor(n / one.length))
    const nest = (open: string, close: string, n: number) => fill(open, (n * open.length) / (open.length + close.length)) + 'x' + fill(close, (n * close.length) / (open.length + close.length))
    const shapes: Record<string, (n: number) => string> = {
      stars: n => nest('*', '*', n), underscores: n => nest('_', '_', n), mixed: n => nest('*_', '_*', n), bold: n => nest('**a ', ' b**', n), struck: n => nest('~~a ', ' b~~', n), closing: n => fill('a* ', n),
      links: n => nest('[', '](a)', n), images: n => nest('![', '](a)', n), brackets: n => fill(']', n), references: n => fill('[a]', n), footnotes: n => fill('[^a] ', n), backticks: n => fill('`a `` ', n),
      quotes: n => fill('>', n), 'many quotes': n => fill('> a\n\n', n), 'nested numbers': n => fill('1. ', n), items: n => fill('- a\n', n), tables: n => 'a|b\n-|-\n' + fill('c|d\n', n), entities: n => fill('&amp;', n),
      paragraphs: n => fill('*a* '.repeat(90) + '\n\n', n), 'nested items': n => fill('- '.repeat(19) + 'a\n\n', n), definitions: n => fill('[a]: b\n', n), html: n => fill('<a ', n),
    }
    for (const [name, make] of Object.entries(shapes)) {
      for (const n of [10_000, 100_000]) {
        const start = performance.now()
        markdownToHtml(formatText(make(n)))
        expect(performance.now() - start, `${name}, ${n} characters`).toBeLessThan(5_000)
      }
    }
  }, 60_000)

  it('take text nested too deep as code', () => {
    const text = '>'.repeat(20_000) + ' ![x](http://evil.test)'
    expect(parse(formatText(text)).map(n => [n.type, textOf(n)])).toEqual([['code', text]])
  })
})

const writeUp = `## Impact

Any user can read **every** invoice by changing \`id\`, see [the API docs][docs] and https://app.example.com/help.

- **Request** as *alice*:
- **Response** with the data of bob:

\`\`\`http
GET /api/invoices/1002 HTTP/1.1
Host: app.example.com
Cookie: session=<alice>
\`\`\`

\`\`\`http
HTTP/1.1 200 OK
Content-Type: text/html

<script>alert(1)</script></code></pre><img src=//evil.test/x>
\`\`\`

![screenshot](https://img.example.com/1.png)

[docs]: https://docs.example.com/invoices "Invoices"`

describe('a write-up with a request and a response', () => {
  const before = parse(writeUp)

  it('keeps its formatting in the Markdown report', () => {
    const [md] = reportsOf('x', { summary: writeUp })
    const after = parse(md)
    expect(values(after, 'code')).toEqual(values(before, 'code'))
    expect(values(after, 'emphasis')).toEqual(['alice'])
    expect(values(after, 'strong')).toEqual(expect.arrayContaining(['Impact', 'every', 'Request', 'Response']))
    expect(values(after, 'inlineCode')).toEqual(expect.arrayContaining(['id', 'https://docs.example.com/invoices "Invoices"', 'https://app.example.com/help', 'https://img.example.com/1.png']))
    expect(md).toContain('see the API docs (`https://docs.example.com/invoices "Invoices"`) and `https://app.example.com/help`.\n\n* **Request** as *alice*:\n')
    expect(md).toContain('\n\nscreenshot (`https://img.example.com/1.png`)\n\n- **Endpoint:**')
  })

  it('shows the same in the HTML report', () => {
    const body = new DOMParser().parseFromString(markdownToHtml(reportsOf('x', { summary: writeUp })[0]), 'text/html')
    expect(Array.from(body.querySelectorAll('pre > code'), el => el.textContent)).toEqual(values(before, 'code'))
    expect(Array.from(body.querySelectorAll('strong'), el => el.textContent)).toEqual(expect.arrayContaining(['Impact', 'every', 'Request']))
    expect(Array.from(body.querySelectorAll('li > strong'), el => el.textContent)).toContain('Response')
    expect(body.querySelectorAll('img, a, script')).toHaveLength(0)
  })
})

describe('the HTML report', () => {
  const doc = (md: string) => new DOMParser().parseFromString(markdownToHtml(md), 'text/html')
  const flat = (s: string) => s.replace(/\s+/g, '')

  it('shows what the Markdown report shows', () => {
    for (const text of [...hostile, ...Array.from({ length: 60 }, () => combine(hostile, ['', ' ', '\n', '\n\n']))].filter(t => t.trim())) {
      const md = reportsOf(text, { goal: text, description: text, summary: text })[1]
      const body = doc(md)
      const task = all(parse(md)).some(n => n.type === 'listItem' && n.checked != null)
      if (!task) expect(flat(body.body.textContent ?? ''), JSON.stringify(text)).toBe(flat(parse(md).map(textOf).join('')))
      expect(body.querySelectorAll('a, img, script, b, style, iframe')).toHaveLength(0)
    }
  }, 60_000)

  it('writes nothing as markup that the Markdown holds as HTML, a link or an image', () => {
    const body = doc('<img src=x> <b>a</b>\n\n<script>b</script>\n\n![c](http://evil.test) [d](javascript:x)\n\n```"><img src=x>\n</code></pre><img src=x>\n```')
    expect(body.querySelectorAll('img, b, script, a')).toHaveLength(0)
    expect(body.querySelector('pre > code')?.textContent).toBe('</code></pre><img src=x>')
  })

  it('takes a section with code that looks like headings and fences as one', () => {
    const code = ['# a', '```', '### b', '~~~', '````', '# c'].join('\n')
    const body = doc(reportsOf('x', { summary: formatText('`````\n' + code + '\n`````\n\n- ```\n  # d\n  ```\n\n> ```\n> # e\n') })[0])
    expect(Array.from(body.querySelectorAll('pre > code'), el => el.textContent)).toEqual([code, '# d', '# e'])
    expect(Array.from(body.querySelectorAll('h1, h2, h3'), el => el.textContent)).toHaveLength(4)
  })

  it('takes time in proportion to the number of findings', () => {
    const finding = findingWith('- **a** `b`\n\n```\nc\n```\n\n'.repeat(20))
    const took = (n: number) => {
      const md = generateReport(Array.from({ length: n }, () => finding))
      const start = performance.now()
      markdownToHtml(md)
      return performance.now() - start
    }
    took(20)
    expect(Math.min(took(200), took(200))).toBeLessThan(25 * Math.max(took(20), took(20)))
  }, 60_000)

  it('keeps the structure of the report', () => {
    const body = doc(reportsOf('a|b', { summary: '- first\n- second' })[1])
    expect(Array.from(body.querySelectorAll('tr'), tr => Array.from(tr.children, td => td.textContent)).find(cells => cells[0] === '7')).toEqual(['7', 'a|b'])
    expect(Array.from(body.querySelectorAll('li'), li => li.textContent)).toContain('second')
    expect(Array.from(body.querySelectorAll('strong'), el => el.textContent)).toContain('Total (active)')
    expect(Array.from(body.querySelectorAll('li code'), el => el.textContent)).toContain('GET a|b')
  })
})
