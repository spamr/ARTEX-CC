import type { Definition, Emphasis, Nodes, Paragraph, PhrasingContent, Root, RootContent, Strong, TableCell, Text } from 'mdast'
import remarkGfm from 'remark-gfm'
import remarkParse from 'remark-parse'
import remarkStringify from 'remark-stringify'
import { unified, type Processor } from 'unified'

// inlineCode matches inlineCode in report/findings.go: target-supplied text
// cannot close the code span or break out of its line.
export function inlineCode(s: string): string {
  let text = s.trim().split(/\s+/).join(' ')
  const longest = Math.max(0, ...(text.match(/`+/g) ?? []).map(r => r.length))
  const fence = '`'.repeat(longest + 1)
  if (text.startsWith('`') || text.endsWith('`')) text = ` ${text} `
  return fence + text + fence
}

// Markdown viewers make links of URLs, www. names and mail addresses without
// any markup, but not inside a code span.
const AUTOLINKED = /:\/\/|\/\/[^\s/]|www\.|[\w.+-]@[\w-]/i

// splitWord returns the part of word to show as code, and the punctuation
// around it, or null when viewers do not link it.
function splitWord(word: string): [string, string, string] | null {
  if (!AUTOLINKED.test(word)) return null
  let start = 0
  let end = word.length
  while (start < end && '("\''.includes(word[start])) start++
  while (end > start && ')"\'.,;:!?'.includes(word[end - 1])) end--
  return [word.slice(0, start), word.slice(start, end), word.slice(end)]
}

function escapeWord(word: string, inTable: boolean): string {
  const parts = splitWord(word)
  if (parts) {
    let code = inlineCode(parts[1])
    // A table is split at every | before code spans are read.
    if (inTable) code = code.replace(/(\\*)\|/g, '$1$1\\|')
    return parts[0] + code + parts[2]
  }
  return word
    .replace(/[\\`*[\]~|]|(?<![\p{L}\p{N}])_|_(?![\p{L}\p{N}])|&(?=#?\w+;)/gu, '\\$&')
    .replace(/^(?:>|#{1,6}$)/, '\\$&')
    .replaceAll('<', '&lt;') // Python-Markdown has no \<
}

// A title, a name or a line of the activity log is short. The time to read a
// long one of brackets grows with the square of its length.
const MAX_INLINE = 2000

// escapeInline makes text one line that a Markdown viewer shows as it is, with
// URLs as code: it can form no link, image, HTML, heading or other markup.
export function escapeInline(text = '', inTable = false): string {
  if (text.length > MAX_INLINE) {
    text = `${text.slice(0, MAX_INLINE).replace(/[\uD800-\uDBFF]$/, '')}... (cut, ${text.length} characters in all)`
  }
  return text.trim().split(/\s+/).map(w => escapeWord(w, inTable)).join(' ')
    .replace(/^(?=[-+] )|^(\d{1,9})(?=[.)] )/, '$1\\')
}

const parser = unified().use(remarkParse).use(remarkGfm)
// The same, but it reads ~ as text and leaves URLs in the text around them,
// whose place in the source is lost otherwise.
const reader = unified().use(remarkParse).use(remarkGfm, { singleTilde: false }).use(function (this: Processor) {
  const data = this.data()
  data.fromMarkdownExtensions = data.fromMarkdownExtensions?.flat().map(ext => ({ ...ext, transforms: [] }))
})
// Reads only the blocks of a text, not what is in its lines.
const blockReader = unified().use(remarkParse).use(remarkGfm).use(function (this: Processor) {
  const data = this.data()
  data.micromarkExtensions = [...(data.micromarkExtensions ?? []), { disable: { null: [
    'attention', 'autolink', 'characterEscape', 'characterReference', 'codeText', 'htmlText', 'labelEnd', 'labelStartImage', 'labelStartLink', 'strikethrough',
    'emailAutolink', 'protocolAutolink', 'wwwAutolink', 'gfmFootnoteCall', 'gfmPotentialFootnoteCall',
  ] } }]
})
const writer = unified().use(remarkGfm, { tablePipeAlign: false }).use(remarkStringify, {
  // The reports use - for their own lists, which a list with another marker
  // cannot run into.
  bullet: '*',
  bulletOther: '+',
  handlers: {
    text: (node: Text, _parent, state, info) =>
      state.safe(node.value, info).replace(/(?<=[\p{L}\p{N}])\\_(?=[\p{L}\p{N}])/gu, '_')
        .replace(/\\+</g, m => (m.length % 2 ? m : `${m.slice(0, -2)}&lt;`)),
  },
})

// Some viewers draw blocks of other languages, such as mermaid, as diagrams.
const CODE_LANGUAGE = /^(?:https?|json|xml|html|css|js|javascript|ts|typescript|sh|bash|shell|console|text|txt|python|py|go|java|php|ruby|sql|yaml|yml|toml|ini|c|cpp|csharp|diff|powershell)$/i

const UNWANTED = new Set(['link', 'linkReference', 'definition', 'image', 'imageReference', 'html', 'footnoteReference', 'footnoteDefinition', 'heading', 'thematicBreak'])

function walk(node: Nodes, visit: (n: Nodes) => void) {
  visit(node)
  if ('children' in node) node.children.forEach(n => walk(n, visit))
}

function plainText(node: Nodes): string {
  if ('children' in node) return node.children.map(plainText).join('')
  return 'value' in node ? node.value : ''
}

// The time to read a text can grow with the square of the emphasis marks or
// brackets in one paragraph and of the quotes in a text, and the time to write
// it with the cube of its nesting. Real texts stay far below these numbers.
const MAX_LENGTH = 20_000
const MAX_MARKS = 400
const MAX_BRACKETS = 200
const MAX_QUOTES = 200
const MAX_NESTING = 40
const NESTED_LINE = /^[ \t]*(?:(?:>[ \t]*|(?:[-+*]|\d{1,9}[.)])[ \t]+)){20}/m

function costly(text: string): boolean {
  if (text.length > MAX_LENGTH || NESTED_LINE.test(text)) return true
  let quotes = 0
  let over = false
  walk(blockReader.parse(text), n => {
    if (n.type === 'blockquote') over ||= ++quotes > MAX_QUOTES
    if (n.type !== 'paragraph' && n.type !== 'heading' && n.type !== 'tableCell') return
    const line = plainText(n)
    over ||= (line.match(/[*~]|(?<![A-Za-z0-9])_|_(?![A-Za-z0-9])/g)?.length ?? 0) > MAX_MARKS || (line.match(/[[\]]/g)?.length ?? 0) > MAX_BRACKETS
  })
  return over
}

function nesting(node: Nodes): number {
  let deepest = 0
  const open: [Nodes, number][] = [[node, 0]]
  for (let next = open.pop(); next; next = open.pop()) {
    const [n, depth] = next
    deepest = Math.max(deepest, depth)
    if ('children' in n) for (const child of n.children) open.push([child, depth + 1])
  }
  return deepest
}

// Chinese, Japanese, Korean and Thai words have no space around their markup.
const WORD = /(?![\p{sc=Han}\p{sc=Hiragana}\p{sc=Katakana}\p{sc=Hangul}\p{sc=Thai}])[\p{L}\p{N}]/u

const textNode = (value: string): Text => ({ type: 'text', value })
const paragraph = (children: PhrasingContent[]): Paragraph => ({ type: 'paragraph', children })

// withoutLinks returns the content of text without what could act on the
// reader or on the rest of a report. What it takes away stays readable: links
// and images as text with the address as code, HTML as text or code, headings
// in bold.
//
// Most recorded text is not written as Markdown. So a backslash and an entity
// stay as they are, and so do * and _ that belong to a path or a name.
function withoutLinks(text: string): Root {
  const root = reader.parse(text)
  if (nesting(root) > MAX_NESTING) throw new RangeError('nested too deep')
  const source = (n: Nodes) => text.slice(n.position!.start.offset, n.position!.end.offset)
  const definitions = new Map<string, Definition>()
  const used = new Set<Definition | undefined>()
  walk(root, n => {
    if (n.type === 'definition' && !definitions.has(n.identifier)) definitions.set(n.identifier, n)
  })
  walk(root, n => {
    if (n.type === 'linkReference' || n.type === 'imageReference') used.add(definitions.get(n.identifier))
  })

  function asWritten(n: Text, inTable: boolean): string {
    const lines = source(n).split(/\r\n|\r|\n/)
    const written = lines.map((line, i) => (i ? line.replace(/^[ \t>]+/, '') : line)).join('\n')
    return inTable ? written.replaceAll('\\|', '|') : written
  }

  // isFormatting tells *word* from *.txt, /a/*/b and __init__.py.
  function isFormatting(n: Emphasis | Strong): boolean {
    const start = n.position!.start.offset!
    const end = n.position!.end.offset!
    const before = /\S*$/.exec(text.slice(Math.max(0, start - 80), start))![0]
    const after = /^\S*/.exec(text.slice(end, end + 80))![0]
    const inWord = WORD.test(before) || WORD.test(after)
    const marks = n.type === 'strong' ? 2 : 1
    const inner = text.slice(start + marks, end - marks)
    if (text[start] === '_') return !inWord && !(marks === 2 && /^\w+$/.test(inner))
    if (WORD.test(before.slice(-1)) || WORD.test(after[0] ?? '') || (before.endsWith('/') && after.startsWith('/'))) return false
    return !inWord || !/^[./\\]|[./\\]$/.test(inner)
  }

  function code(value: string, inTable: boolean): PhrasingContent {
    value = value.trim().replace(/\s+/g, ' ')
    return { type: 'inlineCode', value: inTable ? value.replace(/(\\+)\|/g, '$1$1|') : value }
  }

  function address(label: PhrasingContent[], target: { url: string; title?: string | null } | undefined, inTable: boolean): PhrasingContent[] {
    if (!target?.url.trim()) return label
    const shown = label.map(plainText).join('')
    if (!shown.trim()) return [code(target.url, inTable)]
    if ([shown, `http://${shown}`, `mailto:${shown}`].includes(target.url)) return [code(shown, inTable)]
    return [...label, textNode(' ('), code(target.title ? `${target.url} "${target.title}"` : target.url, inTable), textNode(')')]
  }

  function inline(nodes: PhrasingContent[], inTable: boolean): PhrasingContent[] {
    const parts = nodes.flatMap((n): PhrasingContent[] => {
      switch (n.type) {
        case 'text': return [textNode(asWritten(n, inTable))]
        case 'break': return source(n).startsWith('\\') ? [textNode('\\'), n] : [n]
        case 'html': return [textNode(n.value)]
        case 'link': return address(inline(n.children, inTable), n, inTable)
        case 'linkReference': return address(inline(n.children, inTable), definitions.get(n.identifier), inTable)
        case 'image': return address([textNode(n.alt ?? '')], n, inTable)
        case 'imageReference': return address([textNode(n.alt ?? '')], definitions.get(n.identifier), inTable)
        case 'footnoteReference': return [textNode(`[^${n.label ?? n.identifier}]`)]
        case 'emphasis':
        case 'strong':
          if (!isFormatting(n)) {
            const mark = textNode(text[n.position!.start.offset!].repeat(n.type === 'strong' ? 2 : 1))
            return [mark, ...inline(n.children, inTable), mark]
          }
          return [{ ...n, children: inline(n.children, inTable) }]
        case 'delete': return [{ ...n, children: inline(n.children, inTable) }]
        default: return [n]
      }
    })
    const merged: PhrasingContent[] = []
    for (const n of parts) {
      const last = merged.at(-1)
      if (n.type === 'text' && last?.type === 'text') merged[merged.length - 1] = textNode(last.value + n.value)
      else merged.push(n)
    }
    const out: PhrasingContent[] = []
    const add = (n: PhrasingContent) => {
      if (n.type === 'text' && !n.value) return
      // Two code spans side by side would read as one.
      if (n.type === 'inlineCode' && out.at(-1)?.type === 'inlineCode') out.push(textNode(' '))
      out.push(n)
    }
    for (const n of merged) {
      if (n.type !== 'text') {
        add(n)
        continue
      }
      let plain = ''
      for (const word of n.value.replace(/[ \t]*\n[ \t]*/g, '\n').split(/(\s+)/)) {
        const split = splitWord(word)
        if (!split) {
          plain += word
          continue
        }
        add(textNode(plain + split[0]))
        add(code(split[1], inTable))
        plain = split[2]
      }
      add(textNode(plain))
    }
    return out
  }

  function blocks(nodes: RootContent[]): RootContent[] {
    return nodes.flatMap((n): RootContent[] => {
      switch (n.type) {
        case 'paragraph': return [paragraph(inline(n.children, false))]
        case 'heading': {
          const underline = /(?:=+|-+)[ \t]*$/.exec(source(n))
          if (underline && !source(n).startsWith('#')) return [paragraph([...inline(n.children, false), textNode(`\n${underline[0].trim()}`)])]
          return n.children.length ? [paragraph([{ type: 'strong', children: inline(n.children, false) }])] : []
        }
        case 'thematicBreak': return [paragraph([textNode(source(n))])]
        case 'html': return [{ type: 'code', value: n.value }]
        case 'code': return [{ type: 'code', lang: n.lang && CODE_LANGUAGE.test(n.lang) ? n.lang : null, value: n.value }]
        case 'definition':
          return used.has(n) ? [] : [paragraph([textNode(`[${n.label ?? n.identifier}]: `), ...address([], n, false)])]
        case 'footnoteDefinition': return [paragraph([textNode(`[^${n.label ?? n.identifier}]:`)]), ...blocks(n.children)]
        case 'blockquote': return n.children.length ? [{ ...n, children: blocks(n.children) as typeof n.children }] : []
        case 'list':
          return [{ ...n, children: n.children.map(item => ({ ...item, children: blocks(item.children) as typeof item.children })) }]
        case 'table':
          return [{ ...n, children: n.children.map(row => ({ ...row, children: row.children.map((cell): TableCell => ({ ...cell, children: inline(cell.children, true) })) })) }]
        default: return []
      }
    })
  }

  return { type: 'root', children: blocks(root.children) }
}

const write = (root: Root) => writer.stringify(root).trimEnd()

const asCode = (text: string) => write({ type: 'root', children: [{ type: 'code', value: text }] })

// formatText keeps the formatting of a longer text, such as code blocks, lists
// and bold words, and takes away what withoutLinks does. The result is complete
// in itself, so nothing in it reaches the text after it.
export function formatText(text = ''): string {
  text = text.replace(/^\uFEFF/, '')
  if (!text.trim()) return ''
  try {
    if (costly(text)) return asCode(text)
    const out = write(withoutLinks(text))
    let wanted = true
    walk(parser.parse(out), n => { wanted &&= !UNWANTED.has(n.type) })
    if (wanted && out) return out
  } catch {
    // Nested deeper than MAX_NESTING or than the call stack.
  }
  return asCode(text)
}

// labeled puts label in front of text, on a line of its own when text does not
// start with a paragraph.
export function labeled(label: string, text: string): string {
  const out = formatText(text)
  return `**${label}:**${parser.parse(out).children[0]?.type === 'paragraph' ? ' ' : '\n\n'}${out}`
}

export function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

function toHtml(node: Nodes): string {
  const inner = () => ('children' in node ? node.children.map(toHtml).join('') : '')
  switch (node.type) {
    case 'root': return node.children.map(toHtml).join('\n')
    case 'heading': return `<h${node.depth}>${inner()}</h${node.depth}>`
    case 'paragraph': return `<p>${inner()}</p>`
    case 'strong': return `<strong>${inner()}</strong>`
    case 'emphasis': return `<em>${inner()}</em>`
    case 'delete': return `<del>${inner()}</del>`
    case 'inlineCode': return `<code>${escapeHtml(node.value)}</code>`
    case 'code': return `<pre><code>${escapeHtml(node.value)}</code></pre>`
    case 'break': return '<br>'
    case 'thematicBreak': return '<hr>'
    case 'blockquote': return `<blockquote>${inner()}</blockquote>`
    case 'list': return node.ordered ? `<ol start="${Number(node.start ?? 1)}">${inner()}</ol>` : `<ul>${inner()}</ul>`
    case 'listItem': {
      const box = node.checked == null ? '' : node.checked ? '[x] ' : '[ ] '
      return `<li>${box}${node.children.map(n => (n.type === 'paragraph' && !node.spread ? n.children.map(toHtml).join('') : toHtml(n))).join('')}</li>`
    }
    case 'table': {
      const [head, ...rows] = node.children.map(row => row.children.map(toHtml))
      const line = (cells: string[], tag: string) => `<tr>${cells.map(c => `<${tag}>${c}</${tag}>`).join('')}</tr>`
      return `<table><thead>${line(head, 'th')}</thead><tbody>${rows.map(cells => line(cells, 'td')).join('')}</tbody></table>`
    }
    default: return inner() || ('value' in node ? escapeHtml(node.value) : '')
  }
}

// markdownToHtml reads a report section by section, since the parser takes much
// longer for one large document. Only the report's own headings start a line
// with # outside a code block.
export function markdownToHtml(md: string): string {
  const sections: string[][] = [[]]
  let fence = ''
  for (const line of md.split('\n')) {
    if (fence) {
      if (line === fence) fence = ''
    } else if (line.startsWith('#')) {
      sections.push([])
    } else {
      fence = /^`{3,}/.exec(line)?.[0] ?? ''
    }
    sections.at(-1)!.push(line)
  }
  return sections.map(lines => toHtml(parser.parse(lines.join('\n')))).filter(Boolean).join('\n')
}
