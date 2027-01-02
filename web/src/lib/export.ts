import { formatLocation } from './format'
import type { Activity, CoverageEntry, Credential, Finding, TrafficExchange } from './types'

export function downloadFile(content: string, filename: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

// csvCell puts a ' before a formula start (=, +, -, @, tab, CR, LF, full-width
// ＝＋－＠) at the start of a cell and before =, +, -, @ or their full-width
// forms after a semicolon, tab or line break, looking past spaces and double
// quotes, as report.CSVCell does. A comma is not a boundary: a cell holding a
// comma is double-quoted, as is one holding a semicolon, tab, quote, line
// break or leading space.
export function csvCell(v: unknown): string {
  const s = v == null ? '' : String(v)
  const safe = s.replace(/^(?=[ "]*[=+\-@\t\r\n＝＋－＠])|(?<=[;\t\r\n])(?=[ "]*[=+\-@＝＋－＠])/g, "'")
  return /[",\r\n;\t]/.test(safe) || /^ /.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe
}

export function exportCSV(findings: Finding[], filename: string) {
  const headers = ['ID', 'Severity', 'Vuln Class', 'Endpoint', 'Summary', 'Status', 'Dismissed', 'Node ID', 'Merged Into']
  const rows = findings.map(f => [
    f.id,
    f.severity,
    f.vulnclass,
    formatLocation(f.location),
    f.summary,
    f.status,
    f.dismissed,
    f.node_id,
    f.merged_into,
  ].map(csvCell))
  const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n')
  downloadFile(csv, filename, 'text/csv')
}

export function exportJSON(findings: Finding[], filename: string) {
  const json = JSON.stringify(findings, null, 2)
  downloadFile(json, filename, 'application/json')
}

export function exportTrafficCSV(rows: TrafficExchange[], filename: string) {
  const headers = ['Timestamp', 'Host', 'Method', 'URL', 'Status', 'Content-Type', 'Size', 'Rewritten']
  const csvRows = rows.map(r => [
    new Date(r.ts * 1000).toISOString(),
    r.host,
    r.method,
    r.url_template || r.url,
    r.status,
    r.content_type,
    r.resp_len,
    r.rewritten,
  ].map(csvCell))
  const csv = [headers.join(','), ...csvRows.map(r => r.join(','))].join('\n')
  downloadFile(csv, filename, 'text/csv')
}

export function exportAssetCSV(assets: { id: number; type: string; label: string; data: Record<string, unknown> }[], filename: string) {
  const headers = ['ID', 'Type', 'Label']
  const rows = assets.map(a => [
    a.id,
    a.type,
    a.label,
  ].map(csvCell))
  const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n')
  downloadFile(csv, filename, 'text/csv')
}

export function exportActivityCSV(items: Activity[]) {
  const headers = ['Timestamp', 'Kind', 'Tool', 'Summary', 'Detail', 'Node ID', 'Worker', 'Error']
  const rows = items.map(a => [
    a.created_at ? new Date(a.created_at).toISOString() : '',
    a.kind,
    a.tool,
    a.summary,
    a.detail,
    a.node_id,
    a.worker,
    a.is_error ? 'true' : 'false',
  ].map(csvCell))
  const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n')
  downloadFile(csv, `activity-${new Date().toISOString().slice(0, 10)}.csv`, 'text/csv')
}

export function exportCredentialsCSV(creds: Credential[]) {
  const headers = ['Domain', 'Username', 'Source', 'Note']
  const rows = creds.map(c => [c.domain, c.username, c.source, c.note].map(csvCell))
  const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n')
  downloadFile(csv, `credentials-${new Date().toISOString().slice(0, 10)}.csv`, 'text/csv')
}

export function exportCoverageCSV(entries: CoverageEntry[]) {
  const headers = ['Surface', 'Risk Area', 'Outcome', 'Evidence', 'Reason', 'Worker', 'Updated']
  const rows = entries.map(e => [e.surface, e.risk_area, e.outcome, e.evidence, e.reason, e.worker, e.updated_at].map(csvCell))
  const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n')
  downloadFile(csv, `coverage-${new Date().toISOString().slice(0, 10)}.csv`, 'text/csv')
}
