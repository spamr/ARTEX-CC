import { FileText, Lightbulb, ShieldAlert, Target, Zap, type LucideIcon } from 'lucide-react'
import { statusMeta, type StatusDomain } from '../../lib/status'
import type { GraphNode } from '../../lib/types'

export type NodeKind = GraphNode['kind']

export const KINDS: Record<NodeKind, { label: string; plural: string; icon: LucideIcon }> = {
  goal: { label: 'Goal', plural: 'Goals', icon: Target },
  intent: { label: 'Intent', plural: 'Intents', icon: Zap },
  fact: { label: 'Fact', plural: 'Facts', icon: FileText },
  finding: { label: 'Finding', plural: 'Findings', icon: ShieldAlert },
  hint: { label: 'Hint', plural: 'Hints', icon: Lightbulb },
}

export const KIND_ORDER = Object.keys(KINDS) as NodeKind[]

export function severityOf(node: GraphNode): string {
  return String(node.payload.severity ?? 'medium').toLowerCase()
}

export function nodeText(node: GraphNode): string {
  if (node.state === 'origin') return 'Engagement start'
  const p = node.payload
  const raw = node.kind === 'finding'
    ? p.name ?? p.title ?? p.label ?? p.summary ?? p.text
    : p.label ?? p.text ?? p.summary ?? p.name ?? p.title
  return raw == null || raw === '' ? `${KINDS[node.kind].label} #${node.id}` : String(raw)
}

// The color group a node belongs to. Findings are colored by severity, everything else by kind.
export function toneOf(node: GraphNode): string {
  return node.kind === 'finding' ? `severity-${severityOf(node)}` : node.kind
}

export function isSettled(node: GraphNode): boolean {
  if (typeof node.payload.superseded_by_reopen === 'number') return true
  if (node.kind === 'intent') return node.state === 'done' || node.state === 'stopped' || node.state === 'deleted'
  if (node.kind === 'goal') return node.state === 'abandoned'
  if (node.kind === 'hint') return node.state !== 'active'
  return false
}

export function badgeOf(node: GraphNode): { domain: StatusDomain; value: string } | null {
  switch (node.kind) {
    case 'goal':
    case 'intent':
      return { domain: node.kind, value: node.state }
    case 'hint':
      return { domain: 'node', value: node.state }
    case 'finding':
      return { domain: 'severity', value: severityOf(node) }
    default:
      return null
  }
}

export function describeNode(node: GraphNode): string {
  const badge = badgeOf(node)
  const state = badge ? `, ${statusMeta(badge.domain, badge.value).label.toLowerCase()}` : ''
  return `${KINDS[node.kind].label} ${node.id}${state}: ${nodeText(node)}`
}
