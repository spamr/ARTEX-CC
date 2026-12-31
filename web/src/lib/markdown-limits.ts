const MAX_ELEMENTS = 10_000
const MAX_NESTING = 30
const MAX_INDENT = 100
const MAX_QUOTE_LINES = 2000
const MAX_UNDERLINES = 1000
const MAX_MARKS = 4000

// Whether drawing text as Markdown would freeze the page. A table gets a cell
// for each column in each row, however short the row, and the parser takes
// quadratic time or worse for the rest. Only spaces and tabs are blank in
// Markdown: a line that holds another space character is a table row.
export function tooMuchMarkdown(text: string): boolean {
  let columns = 0
  let elements = 0
  let quotes = 0
  let underlines = 0
  // Since the last blank line: emphasis and closing brackets, and whether a
  // list or quote began, which the lines after it then belong to.
  let marks = 0
  let open = false
  for (const line of text.split(/\r\n|\n|\r/)) {
    if (/^[ \t>]*$/.test(line)) {
      columns = 0
      marks = 0
      open = false
    } else if (/^[ \t>]*[|:-][ \t|:-]*$/.test(line) && line.includes('|')) {
      columns = Math.max(columns, line.split('|').length)
    }
    marks += line.match(/[*~\]]|(?<!\w)_|_(?!\w)/g)?.length ?? 0
    if (/^[ \t>]*(?:-+|=+)[ \t]*$/.test(line)) underlines++
    const [prefix] = /^(?:[ \t>]|[-+*](?=[ \t])|\d{1,9}[.)](?=[ \t]))*/.exec(line) ?? ['']
    const markers = prefix.match(/[^ \t]+/g) ?? []
    const nesting = markers.reduce((n, m) => n + (m.startsWith('>') ? m.length : 1), 0)
    elements += columns + (nesting > 1 ? nesting : 0)
    if (prefix.includes('>') || (open && nesting === 0)) quotes++
    if (nesting > 0) open = true
    const indent = prefix.replaceAll('\t', '    ').length
    if (nesting > MAX_NESTING || (nesting > 0 && indent > MAX_INDENT) || elements > MAX_ELEMENTS || quotes > MAX_QUOTE_LINES || underlines > MAX_UNDERLINES || marks > MAX_MARKS) return true
  }
  return false
}
