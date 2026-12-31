// Characters that render as nothing or as an odd space, or that reorder the
// text around them, are written out, so a call or a file cannot read as
// something other than what runs. The selector that turns a symbol such as a
// heart into its emoji is left alone, as it changes what is drawn. After a
// character that is drawn as an emoji anyway it would not show.
export function visibleText(s: string) {
  return s.replace(/(?!\p{Emoji_Presentation})(?=\p{Emoji})\p{Extended_Pictographic}\u{FE0F}|[^\P{C}\n\t]|[\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u{2800}\u{1D159}]|[^\P{Zs} ]/gu, writtenOut)
}

export function writtenOut(c: string) {
  if (c.length > 1 && c.endsWith('\u{FE0F}')) return c
  return `<U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}>`
}

// Draws text in the order it is stored, whatever letters it has. The control
// characters visibleText writes out would still reorder it.
export const inOrder = '[direction:ltr] [unicode-bidi:bidi-override]'

// Drawing megabytes at once freezes the page.
export const MAX_SHOWN = 20_000

function deeperThan(v: unknown, levels: number): boolean {
  if (typeof v !== 'object' || v === null) return false
  return levels === 0 || Object.values(v).some(x => deeperThan(x, levels - 1))
}

// Indenting a value nested n deep costs 2n characters a line, so only a
// shallow one is indented.
export function jsonText(v: unknown) {
  try {
    return JSON.stringify(v, null, deeperThan(v, 8) ? 0 : 2)
  } catch {
    return '(nested too deeply to show)'
  }
}

export function isShellCall(toolName: string) {
  return toolName === 'Bash' || toolName === 'mcp__artex__capture_command_output'
}

const KEY_ARGS = ['command', 'file_path', 'path', 'pattern', 'url', 'query', 'value', 'description']
const MAX_SUMMARY = 300

// One line that stands for a call where there is no room for all of it. An
// MCP tool gets arguments it does not know too, so theirs are named.
export function callSummary(toolName: string, input: Record<string, unknown> | null | undefined) {
  const args = Object.entries(input ?? {})
  let text = ''
  if (toolName.startsWith('mcp__') && !isShellCall(toolName)) {
    for (const [k, v] of args) {
      if (text.length > MAX_SUMMARY) break
      text += `${text && ', '}${k}: ${typeof v === 'string' ? v : jsonText(v)}`
    }
  } else {
    const strings = args.filter((a): a is [string, string] => typeof a[1] === 'string' && a[1] !== '')
    text = (KEY_ARGS.map(k => strings.find(a => a[0] === k)).find(Boolean) ?? strings[0])?.[1] ?? ''
  }
  return visibleText(text.length > MAX_SUMMARY ? `${text.slice(0, MAX_SUMMARY)}...` : text)
}
