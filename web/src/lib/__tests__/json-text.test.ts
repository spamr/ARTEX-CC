import { describe, expect, it } from 'vitest'
import { indentedJson, jsonText } from '../json-text'

const nested = (n: number) => JSON.parse('['.repeat(n) + ']'.repeat(n))

describe('indentedJson', () => {
  it('indents ordinary values', () => {
    const v = { a: [1, { b: null }], c: 'x', d: {} }
    expect(indentedJson(v)).toBe(JSON.stringify(v, null, 2))
    expect(indentedJson(nested(40))).toBe(JSON.stringify(nested(40), null, 2))
  })

  it('refuses deep and large ones', () => {
    expect(indentedJson(nested(3000))).toBeUndefined()
    expect(indentedJson(Array.from({ length: 20 }, () => nested(3000)))).toBeUndefined()
    expect(indentedJson(Array.from({ length: 100_000 }, () => 1))).toBeUndefined()
  })
})

describe('jsonText', () => {
  it('writes them on one line, whole', () => {
    expect(jsonText(nested(1000))).toBe('['.repeat(1000) + ']'.repeat(1000))
  })
})
