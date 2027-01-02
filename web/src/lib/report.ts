import { formatLocation } from './format'
import { escapeHtml, escapeInline, formatText, inlineCode, labeled } from './markdown'
import type { Activity, Asset, EngagementData, EngagementGoal, Finding, GraphNode, Hint } from './types'

export function hintLabel(h: GraphNode): string {
  const loose = h as GraphNode & { label?: string; text?: string }
  return loose.label || loose.text || (h.payload?.text as string) || (h.payload?.label as string) || `Hint #${h.id}`
}

export function goalLabel(g: EngagementGoal | GraphNode): string {
  const text = 'payload' in g ? g.payload?.text : g.text
  return (typeof text === 'string' && text) || `Goal #${g.id}`
}

export function goalStatus(g: EngagementGoal): string {
  return g.state === 'abandoned' ? 'waived' : g.state
}

export function goalsMet(goals: EngagementGoal[]): string {
  const count = (state: string) => goals.filter(g => g.state === state).length
  const waived = count('abandoned')
  return `${count('met')} / ${goals.length}${waived ? ` (${waived} waived)` : ''}`
}

export function hintStatus(h: Hint): string {
  const p = h.payload ?? {}
  if (h.state === 'consumed') {
    let s = `consumed by ${String(p.consumed_by ?? 'unknown')}`
    if (typeof p.consumed_at === 'string') s += ` at ${p.consumed_at}`
    if (typeof p.consume_note === 'string' && p.consume_note) s += `: ${p.consume_note}`
    return s
  }
  if (h.expired) return `expired at ${String(p.expires_at)}`
  return h.state
}

const escapeCell = (text?: string) => escapeInline(text, true)

const SEVERITY_ORDER: readonly string[] = ['critical', 'high', 'medium', 'low', 'info']

export function severityRank(severity: string): number {
  const i = SEVERITY_ORDER.indexOf(severity)
  return i < 0 ? SEVERITY_ORDER.length : i
}

// An unknown severity sorts last in either direction.
export function compareSeverity(a: string, b: string, dir: 1 | -1 = 1): number {
  const ra = severityRank(a)
  const rb = severityRank(b)
  if (ra === SEVERITY_ORDER.length || rb === SEVERITY_ORDER.length) return ra - rb
  return dir * (ra - rb)
}

export function sortBySeverity(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => compareSeverity(a.severity, b.severity))
}

function findingTitle(f: Finding): string {
  const severity = f.severity.toUpperCase()
  // Some viewers read [text] around a code span as the start of a link.
  return `${escapeInline(f.vulnclass)} ${SEVERITY_ORDER.includes(f.severity) ? `[${severity}]` : `(${escapeInline(severity)})`}`
}

export function generateReport(findings: Finding[], engagementData?: EngagementData): string {
  const now = new Date().toISOString().split('T')[0]
  const critical = findings.filter(f => f.severity === 'critical')
  const high = findings.filter(f => f.severity === 'high')
  const medium = findings.filter(f => f.severity === 'medium')
  const low = findings.filter(f => f.severity === 'low')
  const info = findings.filter(f => f.severity === 'info')

  let md = `# Penetration Test Findings Report\n\n`
  md += `**Generated:** ${now}\n\n`

  if (engagementData) {
    if (engagementData.goal) md += `${labeled('Goal', engagementData.goal)}\n\n`
  }

  md += `## Executive Summary\n\n`
  md += `| Severity | Count |\n|----------|-------|\n`
  md += `| Critical | ${critical.length} |\n`
  md += `| High | ${high.length} |\n`
  md += `| Medium | ${medium.length} |\n`
  md += `| Low | ${low.length} |\n`
  md += `| Info | ${info.length} |\n`
  md += `| **Total** | **${findings.length}** |\n\n`

  md += `## Findings\n\n`

  const sorted = sortBySeverity(findings)

  for (const f of sorted) {
    md += `### ${findingTitle(f)}\n\n`
    md += `${formatText(f.summary)}\n\n`
    if (f.location) md += `- **Endpoint:** ${inlineCode(formatLocation(f.location))}\n`
    md += `- **Status:** ${escapeInline(f.status)}\n`
    if (f.node_id) md += `- **Node:** ${f.node_id}\n`
    if (f.dismissed) md += `- **Dismissed**\n`
    if (f.superseded_by_reopen) md += `- **Superseded:** intent #${f.superseded_by_reopen} was reopened for a redo\n`
    if (f.merged_into) md += `- **Merged into:** #${f.merged_into}\n`
    md += `\n---\n\n`
  }

  return md
}

export function generateFullReport(
  engagement: EngagementData,
  findings: Finding[],
  assets: Asset[],
  activity: Activity[],
): string {
  const now = new Date().toISOString().split('T')[0]
  const sorted = sortBySeverity(findings)
  const active = sorted.filter(f => !f.dismissed && !f.merged_into)
  const critical = active.filter(f => f.severity === 'critical')
  const high = active.filter(f => f.severity === 'high')
  const medium = active.filter(f => f.severity === 'medium')
  const low = active.filter(f => f.severity === 'low')
  const info = active.filter(f => f.severity === 'info')

  const intentsComplete = engagement.done_intents_total
  const intentsOpen = engagement.open_intents.length
  const intentsRunning = engagement.running_intents.length
  const intentsTotal = intentsComplete + intentsOpen + intentsRunning

  let md = ''

  md += `# Engagement Report\n\n`
  if (engagement.goal) md += `${labeled('Goal', engagement.goal)}\n\n`
  if (engagement.description) md += `${formatText(engagement.description)}\n\n`
  md += `**Generated:** ${now}\n\n`

  md += `## Table of Contents\n\n`
  md += `1. Executive Summary\n`
  md += `2. Findings\n`
  md += `3. Asset Inventory\n`
  md += `4. Coverage and Methodology\n`
  md += `5. Activity Summary\n\n`

  md += `---\n\n`

  // Executive Summary
  md += `## 1. Executive Summary\n\n`
  md += `### Findings by Severity\n\n`
  md += `| Severity | Count |\n|----------|-------|\n`
  md += `| Critical | ${critical.length} |\n`
  md += `| High | ${high.length} |\n`
  md += `| Medium | ${medium.length} |\n`
  md += `| Low | ${low.length} |\n`
  md += `| Info | ${info.length} |\n`
  md += `| **Total (active)** | **${active.length}** |\n\n`

  if (findings.length > active.length) {
    const dismissed = findings.filter(f => f.dismissed).length
    const merged = findings.filter(f => f.merged_into).length
    md += `*${dismissed} dismissed, ${merged} merged (${findings.length} total including inactive)*\n\n`
  }

  md += `### Key Statistics\n\n`
  md += `| Metric | Value |\n|--------|-------|\n`
  md += `| Assets discovered | ${assets.length} |\n`
  md += `| Goals met / total | ${goalsMet(engagement.goals)} |\n`
  md += `| Intents completed / total | ${intentsComplete} / ${intentsTotal} |\n`
  md += `| Open intents | ${intentsOpen} |\n`
  md += `| Running intents | ${intentsRunning} |\n\n`

  md += `---\n\n`

  // Findings
  md += `## 2. Findings\n\n`

  if (active.length === 0) {
    md += `No active findings.\n\n`
  }

  md += `| # | Severity | Vuln Class | Summary | Status |\n`
  md += `|---|----------|------------|---------|--------|\n`
  for (let i = 0; i < active.length; i++) {
    const f = active[i]
    md += `| ${i + 1} | ${escapeCell(f.severity.toUpperCase())} | ${escapeCell(f.vulnclass)} | ${escapeCell(f.summary)} | ${escapeCell(f.status)} |\n`
  }
  md += `\n`

  for (const f of active) {
    md += `### ${findingTitle(f)}\n\n`
    md += `${formatText(f.summary)}\n\n`
    if (f.location) md += `- **Endpoint:** ${inlineCode(formatLocation(f.location))}\n`
    md += `- **Status:** ${escapeInline(f.status)}\n`
    if (f.node_id) md += `- **Node:** ${f.node_id}\n`
    if (f.superseded_by_reopen) md += `- **Superseded:** intent #${f.superseded_by_reopen} was reopened for a redo\n`
    md += `\n`
  }

  md += `---\n\n`

  // Asset Inventory
  md += `## 3. Asset Inventory\n\n`

  if (assets.length === 0) {
    md += `No assets discovered.\n\n`
  } else {
    const assetsByType = new Map<string, Asset[]>()
    for (const a of assets) {
      const list = assetsByType.get(a.type) ?? []
      list.push(a)
      assetsByType.set(a.type, list)
    }

    md += `| Type | Count |\n|------|-------|\n`
    for (const [type, list] of assetsByType) {
      md += `| ${escapeCell(type)} | ${list.length} |\n`
    }
    md += `\n`

    for (const [type, list] of assetsByType) {
      md += `### ${escapeInline(type)}\n\n`
      md += `| ID | Label |\n|----|-------|\n`
      for (const a of list) {
        md += `| ${a.id} | ${escapeCell(a.label)} |\n`
      }
      md += `\n`
    }
  }

  md += `---\n\n`

  // Coverage and Methodology
  md += `## 4. Coverage and Methodology\n\n`

  if (engagement.goals.length > 0) {
    md += `### Goals\n\n`
    md += `| Goal | Status |\n|------|--------|\n`
    for (const g of engagement.goals) {
      md += `| ${escapeCell(goalLabel(g))} | ${escapeCell(goalStatus(g))} |\n`
    }
    md += `\n`
    const reasons = engagement.goals.filter(g => g.state === 'abandoned' && g.waive_reason)
    for (const g of reasons) {
      md += `- ${escapeInline(goalLabel(g))} (waived: ${escapeInline(g.waive_reason)})\n`
    }
    if (reasons.length > 0) md += `\n`
  }

  if (engagement.hints.length > 0) {
    md += `### Hints\n\n`
    for (const h of engagement.hints) {
      md += `- ${escapeInline(hintLabel(h))} (${escapeInline(hintStatus(h))})\n`
    }
    md += `\n`
  }

  const coverage = engagement.coverage
  if (coverage && Object.keys(coverage).length > 0) {
    md += `### Coverage Data\n\n`
    md += `| Area | Status |\n|------|--------|\n`
    for (const [area, status] of Object.entries(coverage)) {
      md += `| ${escapeCell(area)} | ${escapeCell(String(status))} |\n`
    }
    md += `\n`
  }

  md += `---\n\n`

  // Activity Summary
  md += `## 5. Activity Summary\n\n`

  const significant = activity.filter(
    a => a.kind !== 'noop' && (a.summary ?? '').trim().length > 0,
  )

  if (significant.length === 0) {
    md += `No significant activity recorded.\n\n`
  } else {
    md += `| Time | Tool | Kind | Summary |\n`
    md += `|------|------|------|---------|\n`
    for (const a of significant.slice(0, 50)) {
      const ts = a.created_at ? a.created_at.split('T')[0] : ''
      md += `| ${ts} | ${escapeCell(a.tool)} | ${escapeCell(a.kind)}${a.is_error ? ' (error)' : ''} | ${escapeCell(a.summary)} |\n`
    }
    md += `\n`
  }

  return md
}

const HTML_STYLES = `
body {
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
  max-width: 900px;
  margin: 2rem auto;
  padding: 0 1.5rem;
  color: #1e293b;
  line-height: 1.6;
}
h1 { font-size: 1.75rem; margin: 1.5rem 0 0.75rem; }
h2 { font-size: 1.35rem; margin: 1.5rem 0 0.5rem; border-bottom: 1px solid #e2e8f0; padding-bottom: 0.25rem; }
h3 { font-size: 1.1rem; margin: 1rem 0 0.4rem; }
table { border-collapse: collapse; width: 100%; margin: 0.75rem 0; }
th, td { border: 1px solid #cbd5e1; padding: 0.4rem 0.75rem; text-align: left; font-size: 0.875rem; }
th { background: #f1f5f9; font-weight: 600; }
tr:nth-child(even) td { background: #f8fafc; }
ul, ol { margin: 0.5rem 0; padding-left: 1.5rem; }
li { margin: 0.2rem 0; }
hr { border: none; border-top: 1px solid #e2e8f0; margin: 1.5rem 0; }
p { margin: 0.5rem 0; }
p, li { white-space: pre-line; overflow-wrap: anywhere; }
blockquote { margin: 0.5rem 0; padding-left: 1rem; border-left: 3px solid #cbd5e1; color: #475569; }
pre { background: #f1f5f9; padding: 0.75rem; border-radius: 3px; white-space: pre-wrap; overflow-wrap: anywhere; }
pre code { padding: 0; }
code { background: #f1f5f9; padding: 0.1rem 0.3rem; border-radius: 3px; font-size: 0.85em; }
strong { font-weight: 600; }
@media print {
  body { margin: 0; padding: 0; max-width: none; }
  table { page-break-inside: auto; }
  tr { page-break-inside: avoid; }
  h2, h3 { page-break-after: avoid; }
}
`

export function wrapHtmlDocument(bodyHtml: string, title: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>${escapeHtml(title)}</title>
<style>${HTML_STYLES}</style>
</head>
<body>
${bodyHtml}
</body>
</html>`
}
