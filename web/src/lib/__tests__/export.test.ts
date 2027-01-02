import { describe, it, expect, vi, beforeEach } from 'vitest'
import { csvCell, downloadFile, exportActivityCSV, exportAssetCSV, exportCoverageCSV, exportCredentialsCSV, exportCSV, exportJSON, exportTrafficCSV } from '../export'
import type { Finding, TrafficExchange } from '../types'

describe('downloadFile', () => {
  let clickSpy: ReturnType<typeof vi.fn>
  let createObjectURLSpy: ReturnType<typeof vi.fn>
  let revokeObjectURLSpy: ReturnType<typeof vi.fn>

  beforeEach(() => {
    clickSpy = vi.fn()
    createObjectURLSpy = vi.fn().mockReturnValue('blob:test')
    revokeObjectURLSpy = vi.fn()

    vi.stubGlobal('URL', {
      createObjectURL: createObjectURLSpy,
      revokeObjectURL: revokeObjectURLSpy,
    })

    vi.spyOn(document, 'createElement').mockReturnValue({
      href: '',
      download: '',
      click: clickSpy,
    } as unknown as HTMLAnchorElement)
  })

  it('creates a blob URL, clicks, and revokes', () => {
    downloadFile('content', 'file.txt', 'text/plain')

    expect(createObjectURLSpy).toHaveBeenCalledOnce()
    expect(clickSpy).toHaveBeenCalledOnce()
    expect(revokeObjectURLSpy).toHaveBeenCalledWith('blob:test')
  })

  it('sets the download attribute to the filename', () => {
    const mockAnchor = { href: '', download: '', click: vi.fn() }
    vi.spyOn(document, 'createElement').mockReturnValue(mockAnchor as unknown as HTMLAnchorElement)

    downloadFile('data', 'report.csv', 'text/csv')

    expect(mockAnchor.download).toBe('report.csv')
    expect(mockAnchor.href).toBe('blob:test')
  })
})

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: 1,
    node_id: 10,
    vulnclass: 'sqli',
    severity: 'high' as Finding['severity'],
    summary: 'SQL injection in login',
    state: 'open',
    status: 'confirmed',
    merged_into: 0,
    dismissed: false,
    dismiss_reason: '',
    ...overrides,
  }
}

describe('exportCSV', () => {
  beforeEach(() => {
    vi.stubGlobal('URL', {
      createObjectURL: vi.fn().mockReturnValue('blob:test'),
      revokeObjectURL: vi.fn(),
    })
    vi.spyOn(document, 'createElement').mockReturnValue({
      href: '', download: '', click: vi.fn(),
    } as unknown as HTMLAnchorElement)
  })

  it('generates CSV with headers and rows', () => {
    const findings = [makeFinding()]
    const spy = vi.fn()
    vi.stubGlobal('Blob', class {
      parts: string[]
      constructor(parts: string[]) { this.parts = parts; spy(parts[0]) }
    })

    exportCSV(findings, 'findings.csv')

    const csv = spy.mock.calls[0][0] as string
    const lines = csv.split('\n')
    expect(lines[0]).toBe('ID,Severity,Vuln Class,Endpoint,Summary,Status,Dismissed,Node ID,Merged Into')
    expect(lines[1]).toBe('1,high,sqli,,SQL injection in login,confirmed,false,10,0')
  })

  it('writes the endpoint of a finding that has one', () => {
    const findings = [makeFinding({ location: { method: 'POST', path: '/graphql', operation: 'user', parameter: 'id' } })]
    const spy = vi.fn()
    vi.stubGlobal('Blob', class {
      parts: string[]
      constructor(parts: string[]) { this.parts = parts; spy(parts[0]) }
    })

    exportCSV(findings, 'findings.csv')

    const csv = spy.mock.calls[0][0] as string
    expect(csv.split('\n')[1]).toContain('sqli,"POST /graphql (operation user, parameter id)",SQL injection in login')
  })

  it('neutralizes cells a spreadsheet would read as formulas', () => {
    const findings = [makeFinding({
      vulnclass: '@SUM(1)',
      summary: '=1+1',
      status: '-x',
      location: { method: '=HYPERLINK("http://evil.test","x")&"', path: '/a' },
    })]
    const spy = vi.fn()
    vi.stubGlobal('Blob', class {
      parts: string[]
      constructor(parts: string[]) { this.parts = parts; spy(parts[0]) }
    })

    exportCSV(findings, 'findings.csv')

    const csv = spy.mock.calls[0][0] as string
    expect(csv.split('\n')[1]).toBe(`1,high,'@SUM(1),"'=HYPERLINK(""http://evil.test"",""x"")&"" /a",'=1+1,'-x,false,10,0`)
  })

  it('escapes double quotes in summary', () => {
    const findings = [makeFinding({ summary: 'Contains "quotes"' })]
    const spy = vi.fn()
    vi.stubGlobal('Blob', class {
      parts: string[]
      constructor(parts: string[]) { this.parts = parts; spy(parts[0]) }
    })

    exportCSV(findings, 'test.csv')

    const csv = spy.mock.calls[0][0] as string
    expect(csv).toContain('"Contains ""quotes"""')
  })
})

describe('csvCell', () => {
  it('quotes formula prefixes and fields that need quoting', () => {
    expect(csvCell('plain')).toBe('plain')
    expect(csvCell(42)).toBe('42')
    expect(csvCell(undefined)).toBe('')
    for (const p of ['=', '+', '-', '@']) expect(csvCell(`${p}x`)).toBe(`'${p}x`)
    expect(csvCell('\tx')).toBe('"\'\tx"')
    expect(csvCell('\rx')).toBe(`"'\rx"`)
    expect(csvCell('\nx')).toBe(`"'\nx"`)
    for (const p of ['＝', '＋', '－', '＠']) expect(csvCell(`${p}x`)).toBe(`'${p}x`)
    expect(csvCell('x=1')).toBe('x=1')
    expect(csvCell('a,b')).toBe('"a,b"')
    expect(csvCell('say "hi"')).toBe('"say ""hi"""')
  })
})


// Same input and expected cell table as csvCellCases in
// tools/csv_export_safety_test.go, so the web and Go encoders stay equal.
const csvCellCases: [string, string][] = [
  ['plain text', 'plain text'],
  ['a,b', '"a,b"'],
  ['say "hi"', '"say ""hi"""'],
  ['line1\nline2', '"line1\nline2"'],
  [' lead', '" lead"'],
  ['trail ', 'trail '],
  ['a;b', '"a;b"'],
  ['a\tb', '"a\tb"'],
  ['semi; "quoted"', '"semi; ""quoted"""'],
  ['x; y', '"x; y"'],
  ['é=1', 'é=1'],
  ['x=1', 'x=1'],
  ['full＝width', 'full＝width'],
  ['para one\n\npara two', '"para one\n\npara two"'],
  ['line one\r\nline two', '"line one\r\nline two"'],
  ['cc, @joe', '"cc, @joe"'],
  ['a, -5 and b', '"a, -5 and b"'],
  ['Steps:\n- open', "\"Steps:\n'- open\""],
  ['x,=1+1', '"x,=1+1"'],
  ['x\r=1+1', '"x\r\'=1+1"'],
  ['x; "=1+1"', '"x;\' ""=1+1"""'],
  ['\ufefflead', '\ufefflead'],
  ['\u0085lead', '\u0085lead'],
  ['x;=1+1', '"x;\'=1+1"'],
  ['x; =1+1', '"x;\' =1+1"'],
  ['x;"=1+1"', '"x;\'""=1+1"""'],
  ['x\t=1+1', '"x\t\'=1+1"'],
  ['x\n=1+1', '"x\n\'=1+1"'],
  ['=1+1', '\'=1+1'],
  [' =1+1', '\' =1+1'],
  ['"=1+1"', '"\'""=1+1"""'],
  ['', ''],
]

describe('csvCell cells', () => {
  it('encodes each cell as the Go csvQuote table expects', () => {
    for (const [input, want] of csvCellCases) expect(csvCell(input)).toBe(want)
  })
})

describe('exportJSON', () => {
  beforeEach(() => {
    vi.stubGlobal('URL', {
      createObjectURL: vi.fn().mockReturnValue('blob:test'),
      revokeObjectURL: vi.fn(),
    })
    vi.spyOn(document, 'createElement').mockReturnValue({
      href: '', download: '', click: vi.fn(),
    } as unknown as HTMLAnchorElement)
  })

  it('generates pretty-printed JSON', () => {
    const findings = [makeFinding()]
    const spy = vi.fn()
    vi.stubGlobal('Blob', class {
      parts: string[]
      constructor(parts: string[]) { this.parts = parts; spy(parts[0]) }
    })

    exportJSON(findings, 'findings.json')

    const json = spy.mock.calls[0][0] as string
    expect(JSON.parse(json)).toEqual(findings)
    expect(json).toContain('\n')
  })
})

describe('exportTrafficCSV', () => {
  beforeEach(() => {
    vi.stubGlobal('URL', {
      createObjectURL: vi.fn().mockReturnValue('blob:test'),
      revokeObjectURL: vi.fn(),
    })
    vi.spyOn(document, 'createElement').mockReturnValue({
      href: '', download: '', click: vi.fn(),
    } as unknown as HTMLAnchorElement)
  })

  it('generates traffic CSV with correct headers', () => {
    const rows: TrafficExchange[] = [{
      id: 'abc',
      ts: 1700000000,
      host: 'example.com',
      method: 'GET',
      url_template: '/api/v1',
      url: '/api/v1',
      status: 200,
      content_type: 'application/json',
      resp_len: 1234,
      rewritten: false,
    }]
    const spy = vi.fn()
    vi.stubGlobal('Blob', class {
      parts: string[]
      constructor(parts: string[]) { this.parts = parts; spy(parts[0]) }
    })

    exportTrafficCSV(rows, 'traffic.csv')

    const csv = spy.mock.calls[0][0] as string
    const lines = csv.split('\n')
    expect(lines[0]).toBe('Timestamp,Host,Method,URL,Status,Content-Type,Size,Rewritten')
    expect(lines[1]).toContain('example.com')
    expect(lines[1]).toContain('GET')
  })
})

describe('exportAssetCSV', () => {
  beforeEach(() => {
    vi.stubGlobal('URL', {
      createObjectURL: vi.fn().mockReturnValue('blob:test'),
      revokeObjectURL: vi.fn(),
    })
    vi.spyOn(document, 'createElement').mockReturnValue({
      href: '', download: '', click: vi.fn(),
    } as unknown as HTMLAnchorElement)
  })

  it('generates asset CSV with correct headers', () => {
    const assets = [{ id: 1, type: 'host', label: 'example.com', data: {} }]
    const spy = vi.fn()
    vi.stubGlobal('Blob', class {
      parts: string[]
      constructor(parts: string[]) { this.parts = parts; spy(parts[0]) }
    })

    exportAssetCSV(assets, 'assets.csv')

    const csv = spy.mock.calls[0][0] as string
    const lines = csv.split('\n')
    expect(lines[0]).toBe('ID,Type,Label')
    expect(lines[1]).toContain('example.com')
  })
})

describe('page CSV exports', () => {
  let written: string[]
  beforeEach(() => {
    written = []
    vi.stubGlobal('URL', {
      createObjectURL: vi.fn().mockReturnValue('blob:test'),
      revokeObjectURL: vi.fn(),
    })
    vi.spyOn(document, 'createElement').mockReturnValue({
      href: '', download: '', click: vi.fn(),
    } as unknown as HTMLAnchorElement)
    vi.stubGlobal('Blob', class {
      constructor(parts: string[]) { written.push(parts[0]) }
    })
  })

  it('neutralizes formula cells in the activity export', () => {
    exportActivityCSV([{
      id: 1, exploration_id: 1, kind: '+k', tool: '-t', summary: '=HYPERLINK("http://evil.test","x")', detail: '@d',
      node_id: 7, worker: 'w, x', is_error: true, created_at: '2026-01-01T00:00:00Z',
    }])
    expect(written[0].split('\n')).toEqual([
      'Timestamp,Kind,Tool,Summary,Detail,Node ID,Worker,Error',
      `2026-01-01T00:00:00.000Z,'+k,'-t,"'=HYPERLINK(""http://evil.test"",""x"")",'@d,7,"w, x",true`,
    ])
  })

  it('neutralizes formula cells in the credentials and coverage exports', () => {
    exportCredentialsCSV([{ id: 1, domain: 'a.test', username: '=cmd', source: '+s', note: '\tn' }])
    exportCoverageCSV([{ surface: '@s', risk_area: 'idor', outcome: '-o', evidence: '=e', reason: '', updated_at: '2026-01-01' }])
    expect(written[0].split('\n')[1]).toBe(`a.test,'=cmd,'+s,"'\tn"`)
    expect(written[1].split('\n')[1]).toBe(`'@s,idor,'-o,'=e,,,2026-01-01`)
  })
})

const csvFormula = '=+-@\t\r\n＝＋－＠'

function parseCSVWith(text: string, sep: string): string[][] {
  const rows: string[][] = []
  let row: string[] = []
  let cell = ''
  let inQuotes = false
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (inQuotes) {
      if (c === '"') {
        if (text[i + 1] === '"') { cell += '"'; i++ } else { inQuotes = false }
      } else {
        cell += c
      }
    } else if (c === '"' && cell === '') {
      inQuotes = true
    } else if (c === sep) {
      row.push(cell); cell = ''
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++
      row.push(cell); rows.push(row); row = []; cell = ''
    } else {
      cell += c
    }
  }
  if (cell !== '' || row.length > 0) { row.push(cell); rows.push(row) }
  return rows
}

function expectSafeCSV(label: string, csv: string) {
  for (const sep of [',', ';', '\t']) {
    for (const row of parseCSVWith(csv, sep)) {
      for (const cell of row) {
        const t = cell.replace(/^\s+/, '')
        if (t && csvFormula.includes(t[0])) {
          throw new Error(`${label}: cell ${JSON.stringify(cell)} read with ${JSON.stringify(sep)} starts a formula`)
        }
      }
    }
    if (sep === ',') continue
    for (const line of csv.split(/\r\n|\r|\n/)) {
      for (const piece of line.split(sep)) {
        const p = piece.replace(/^[\s"]+/, '')
        if (p && csvFormula.includes(p[0])) {
          throw new Error(`${label}: splitting on ${JSON.stringify(sep)} leaves ${JSON.stringify(piece)} starting a formula`)
        }
      }
    }
  }
}

describe('CSV exports under comma, semicolon and tab', () => {
  let written: string[]
  beforeEach(() => {
    written = []
    vi.stubGlobal('URL', {
      createObjectURL: vi.fn().mockReturnValue('blob:test'),
      revokeObjectURL: vi.fn(),
    })
    vi.spyOn(document, 'createElement').mockReturnValue({
      href: '', download: '', click: vi.fn(),
    } as unknown as HTMLAnchorElement)
    vi.stubGlobal('Blob', class {
      constructor(parts: string[]) { written.push(parts[0]) }
    })
  })

  const messy = ['x;=1+1', 'x,=1+1', 'x\t=1+1', 'x; =1+1', 'x;"=1+1"', 'x; "=1+1"', 'x\n=1+1', 'x\r=1+1', 'x\r\n=1+1', 'x;\t=1+1', 'x;\n=1+1', ' =1+1', '"=1+1"', 'x;＝1+1', 'x;;=1+1', 'x;+1', 'Steps:\n- open', 'Steps:\n -1 done']

  it('keeps a formula out of every cell in every export', () => {
    exportCSV(messy.map((m, i) => makeFinding({
      id: i + 1, vulnclass: m, status: m, summary: m,
      location: { method: m, path: m, parameter: m, operation: m },
    })), 'findings.csv')
    exportTrafficCSV(messy.map((m, i) => ({
      id: String(i), ts: 1700000000, host: m, method: m, url_template: m, url: m,
      status: 200, content_type: m, resp_len: 1, rewritten: false,
    })), 'traffic.csv')
    exportAssetCSV(messy.map((m, i) => ({ id: i, type: m, label: m, data: {} })), 'assets.csv')
    exportActivityCSV(messy.map((m, i) => ({
      id: i, exploration_id: 1, kind: m, tool: m, summary: m, detail: m, worker: m,
      is_error: false, created_at: '2026-01-01T00:00:00Z',
    })))
    exportCredentialsCSV(messy.map((m, i) => ({ id: i, domain: m, username: m, source: m, note: m })))
    exportCoverageCSV(messy.map(m => ({
      surface: m, risk_area: m, outcome: m, evidence: m, reason: m, worker: m, updated_at: '2026-01-01',
    })))

    expect(written).toHaveLength(6)
    written.forEach((csv, i) => expectSafeCSV(`export ${i}`, csv))
  })

  it('reads ordinary text back unchanged with the comma', () => {
    const ordinary = ['plain text', 'a,b', 'say "hi"', 'line1\nline2', ' lead', 'trail ', 'a;b', 'a\tb', 'semi; "quoted"', 'x; y', 'é=1', 'x=1', 'full＝width', 'para one\n\npara two', 'line one\r\nline two', 'cc, @joe', 'a, -5 and b']
    exportCSV(ordinary.map((o, i) => makeFinding({ id: i + 1, summary: o })), 'findings.csv')
    exportCredentialsCSV(ordinary.map((o, i) => ({ id: i, domain: o, username: o, source: '', note: '' })))
    exportCoverageCSV(ordinary.map(o => ({ surface: o, risk_area: 'r', outcome: 'o', evidence: '', reason: '', updated_at: '2026-01-01' })))

    const findings = parseCSVWith(written[0], ',')
    const creds = parseCSVWith(written[1], ',')
    const coverage = parseCSVWith(written[2], ',')
    ordinary.forEach((o, i) => {
      expect(findings[i + 1][4]).toBe(o)
      expect(creds[i + 1][1]).toBe(o)
      expect(coverage[i + 1][0]).toBe(o)
    })
    // a cell holding a semicolon or tab is quoted
    expect(written[1]).toContain('"a;b"')
    expect(written[1]).toContain('"a\tb"')
  })
})
