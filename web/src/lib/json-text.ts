const MAX_DEPTH = 50
const MAX_LINES = 5000

// The value indented, or undefined when that would freeze the page: the
// indentation of a value nested n deep takes n² characters. Measured first, as
// writing it out can already take gigabytes.
export function indentedJson(v: unknown): string | undefined {
  let lines = 0
  const fits = (x: unknown, depth: number): boolean => {
    if (typeof x !== 'object' || x === null) return true
    const items = Object.values(x)
    lines += items.length + 1
    return depth < MAX_DEPTH && lines <= MAX_LINES && items.every(i => fits(i, depth + 1))
  }
  return fits(v, 0) ? JSON.stringify(v, null, 2) : undefined
}

export function jsonText(v: unknown): string {
  try {
    return indentedJson(v) ?? JSON.stringify(v)
  } catch {
    return '(nested too deeply to show)'
  }
}
