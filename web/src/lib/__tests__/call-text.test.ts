import { describe, expect, it } from 'vitest'
import { callSummary, jsonText, visibleText } from '../call-text'

describe('visibleText', () => {
  it('writes out characters that reorder text, show nothing or look like a space', () => {
    const hidden = [
      0x01, 0x0d, 0x1b, 0x7f, 0x85, 0xa0, 0xad, 0x34f, 0x61c, 0x115f, 0x17b4, 0x17b5, 0x180b, 0x180e, 0x200b, 0x200d, 0x200e, 0x200f, 0x2028, 0x2029, 0x202a,
      0x202e, 0x202f, 0x2060, 0x2066, 0x2069, 0x2800, 0x3000, 0x3164, 0xfe0f, 0xfeff, 0xffa0, 0xfff9, 0x1d159, 0x1d173, 0xe0001, 0xe0041, 0xe0100, 0xe000,
    ]
    for (const c of hidden) expect(visibleText(`a${String.fromCodePoint(c)}b`)).toBe(`a<U+${c.toString(16).toUpperCase().padStart(4, '0')}>b`)
  })

  it('leaves the selector of a symbol alone, but not where it does not show', () => {
    const vs = String.fromCodePoint(0xfe0f)
    for (const c of [0x2764, 0x26a0, 0xa9, 0x1f6e0]) {
      const emoji = String.fromCodePoint(c) + vs
      expect(visibleText(`a ${emoji}${emoji} b`)).toBe(`a ${emoji}${emoji} b`)
      expect(visibleText(`${emoji}${vs}`)).toBe(`${emoji}<U+FE0F>`)
    }
    for (const c of ['a', '1', '#', '/', ' ', String.fromCodePoint(0x1f600), String.fromCodePoint(0x26a1), String.fromCodePoint(0x5d0)])
      expect(visibleText(`${c}${vs}`)).toBe(`${c}<U+FE0F>`)
    expect(visibleText(`${vs}x`)).toBe('<U+FE0F>x')
    expect(visibleText(String.fromCodePoint(0x2764, 0xfe0e))).toMatch(/<U\+FE0E>$/)
  })

  it('leaves ordinary text alone', () => {
    const text = 'ls -l "a b" | é e\u0301 中文 \u05d0\u05d1 \u0639\u0631 😀\n\tend'
    expect(visibleText(text)).toBe(text)
  })
})

describe('jsonText', () => {
  const nested = (depth: number, n: number) => JSON.parse('['.repeat(depth) + Array(n).fill('1').join(',') + ']'.repeat(depth))

  it('indents what is shallow', () => {
    expect(jsonText({ a: [1] })).toBe('{\n  "a": [\n    1\n  ]\n}')
  })

  it('takes space in proportion to the value, however deep', () => {
    expect(jsonText(nested(90, 50_000)).length).toBeLessThan(110_000)
    expect(jsonText(nested(8, 50_000)).length).toBeLessThan(1_000_000)
    expect(jsonText(nested(9990, 1)).length).toBeLessThan(21_000)
  })
})

describe('callSummary', () => {
  const replay = 'mcp__artex__traffic_replay'

  it('is the command of a shell call', () => {
    expect(callSummary('Bash', { description: 'x', command: 'ls \u202e' })).toBe('ls <U+202E>')
    expect(callSummary('mcp__artex__capture_command_output', { finding_id: 1, command: 'id' })).toBe('id')
  })

  it('names the arguments of other MCP tools, which may not know them', () => {
    expect(callSummary(replay, { command: 'GET /health', id: 'e1', modify_method: 'DELETE' })).toBe('command: GET /health, id: e1, modify_method: DELETE')
    expect(callSummary(replay, { command: 'a'.repeat(400), id: 'e1' })).toMatch(/^command: a+\.\.\.$/)
  })

  it('is the main argument of a tool of Claude Code', () => {
    expect(callSummary('WebFetch', { prompt: 'p', url: 'http://a/' })).toBe('http://a/')
    expect(callSummary('Read', null)).toBe('')
  })
})
