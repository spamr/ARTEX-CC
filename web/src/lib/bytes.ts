const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'))

const INVALID = -1
const ZWNJ = 0x200c
const ZWJ = 0x200d

// runeAt decodes the UTF-8 character at i, or a single INVALID byte.
function runeAt(bytes: Uint8Array, i: number): [rune: number, size: number] {
  const lead = bytes[i]
  if (lead < 0x80) return [lead, 1]
  const size = lead < 0xc2 || lead > 0xf4 ? 0 : lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4
  if (size === 0 || i + size > bytes.length) return [INVALID, 1]
  let rune = lead & (0xff >> (size + 1))
  for (let j = i + 1; j < i + size; j++) {
    if ((bytes[j] & 0xc0) !== 0x80) return [INVALID, 1]
    rune = (rune << 6) | (bytes[j] & 0x3f)
  }
  const overlong = rune < (size === 2 ? 0x80 : size === 3 ? 0x800 : 0x10000)
  const surrogate = rune >= 0xd800 && rune <= 0xdfff
  return overlong || surrogate || rune > 0x10ffff ? [INVALID, 1] : [rune, size]
}

function invisible(r: number): boolean {
  return (
    r === 0xad || r === 0x34f || r === 0x61c || r === 0xfeff ||
    (r >= 0x200b && r <= 0x200f) ||
    (r >= 0x202a && r <= 0x202e) ||
    (r >= 0x2060 && r <= 0x206f) ||
    (r >= 0xfff9 && r <= 0xfffb) ||
    (r >= 0xe0000 && r <= 0xe007f) ||
    (r >= 0xe0100 && r <= 0xe01ef)
  )
}

function variation(r: number): boolean {
  return r >= 0xfe00 && r <= 0xfe0f
}

function joins(r: number): boolean {
  return r >= 0x600 && r !== 0xfffd && !invisible(r)
}

// textDump shows bytes as printableBytes in tools/traffic_streams.go gives them
// to agents, which explains the rules. The one difference is the carriage
// return, which a browser would not show: it is dropped before a line feed and
// escaped elsewhere.
export function textDump(bytes: Uint8Array): string {
  const out: string[] = []
  let run: string[] = []
  const endRun = () => {
    if (run.length > 0) out.push(`\\x{${run.join(' ')}}`)
    run = []
  }
  let prev = INVALID
  for (let i = 0; i < bytes.length; ) {
    const [rune, size] = runeAt(bytes, i)
    const next = i + size < bytes.length ? runeAt(bytes, i + size)[0] : INVALID
    const control = rune < 0x20 ? rune !== 0x0a && rune !== 0x09 : rune >= 0x7f && rune < 0xa0
    const joiner = (rune === ZWNJ || rune === ZWJ) && joins(prev) && joins(next)
    const literalEscape = rune === 0x5c && bytes[i + 1] === 0x78 && bytes[i + 2] === 0x7b
    if (rune === 0x0d && next === 0x0a) {
      endRun()
    } else if (control || literalEscape || (variation(rune) && variation(prev)) || (invisible(rune) && !joiner)) {
      for (const b of bytes.subarray(i, i + size)) run.push(HEX[b].toUpperCase())
    } else {
      endRun()
      out.push(String.fromCodePoint(rune))
    }
    prev = rune
    i += size
  }
  endRun()
  return out.join('')
}

export function hexDump(bytes: Uint8Array, offset: number, columns: number): string {
  const lines: string[] = []
  for (let i = 0; i < bytes.length; i += columns) {
    let hex = ''
    let ascii = ''
    for (let j = i; j < i + columns; j++) {
      if (j < bytes.length) {
        const b = bytes[j]
        hex += HEX[b] + ' '
        ascii += b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.'
      } else {
        hex += '   '
      }
    }
    lines.push(`${(offset + i).toString(16).padStart(6, '0')}  ${hex} ${ascii}`)
  }
  return lines.join('\n')
}

// hexColumns is 16 bytes a row, or 8 where a 16-byte row would not fit in
// width pixels of the 12px monospace font.
export function hexColumns(width: number): 8 | 16 {
  return width >= 73 * 7.25 ? 16 : 8
}
