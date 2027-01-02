import { useEffect, useMemo, useRef, useState } from 'react'
import { Ban, X, ExternalLink, RotateCcw } from 'lucide-react'
import { Link } from 'react-router-dom'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { cn } from '../../lib/utils'
import { StatusBadge } from '../StatusBadge'
import { Button } from '../ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '../ui/dialog'
import { Textarea } from '../ui/textarea'
import { reopenNode, waiveGoal } from '../../lib/api'
import { formatLocation } from '../../lib/format'
import type { FindingLocation, GraphNode, GraphEdge, ReopenResult } from '../../lib/types'
import { jsonText } from '../../lib/json-text'
import { KINDS, badgeOf, nodeText, toneOf } from './kinds'
import { ancestorsOf } from './lineage'

const OUTGOING: [GraphEdge['rel'], string][] = [
  ['spawns', 'Goals set'],
  ['yields', 'Produced'],
  ['derived_from', 'Led to'],
  ['proves', 'Proves'],
]

interface Props {
  node: GraphNode
  edges: GraphEdge[]
  allNodes: GraphNode[]
  open?: boolean
  // Moves focus into the panel, for a node opened from the keyboard or from the panel itself.
  takeFocus?: boolean
  onClose: () => void
  onSelectNode: (nodeId: number) => void
}

function PayloadField({ label, value }: { label: string; value: unknown }) {
  if (value == null || value === '') return null
  const display = typeof value === 'object' ? jsonText(value) : String(value)
  return (
    <div className="mb-2">
      <dt className="text-xs font-medium first-letter:uppercase text-muted-foreground mb-0.5">{label.replaceAll('_', ' ')}</dt>
      <dd className="text-sm text-foreground whitespace-pre-wrap break-words">{display}</dd>
    </div>
  )
}

function canReopen(node: GraphNode): boolean {
  return (node.kind === 'intent' && (node.state === 'done' || node.state === 'stopped')) ||
    (node.kind === 'goal' && (node.state === 'met' || node.state === 'abandoned'))
}

function canWaive(node: GraphNode): boolean {
  return node.kind === 'goal' && node.state === 'open'
}

function ReasonDialog({ node, waive, open, onOpenChange }: { node: GraphNode; waive: boolean; open: boolean; onOpenChange: (open: boolean) => void }) {
  const qc = useQueryClient()
  const [reason, setReason] = useState('')
  const send = useMutation({
    mutationFn: async (r: string): Promise<Partial<ReopenResult>> => waive ? waiveGoal(node.id, r) : reopenNode(node.id, r),
    onSuccess: (res) => {
      for (const key of ['graph', 'engagement', 'findings']) qc.invalidateQueries({ queryKey: [key] })
      const goals = res.reopened_goals ?? []
      toast.success(
        goals.length > 0
          ? `${node.kind === 'goal' ? 'Goal' : 'Intent'} #${node.id} reopened, along with goal ${goals.map((g) => `#${g}`).join(', ')}`
          : `${node.kind === 'goal' ? 'Goal' : 'Intent'} #${node.id} ${waive ? 'waived' : 'reopened'}`,
      )
      setReason('')
      onOpenChange(false)
    },
    onError: (err: Error) => toast.error(`Failed to ${waive ? 'waive' : 'reopen'}: ${err.message}`),
  })

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            const r = reason.trim()
            if (r) send.mutate(r)
          }}
        >
          <DialogHeader>
            <DialogTitle>{waive ? 'Waive' : 'Reopen'} {node.kind} #{node.id}?</DialogTitle>
            <DialogDescription>
              {waive
                ? 'Agents stop working toward the goal, and the Report page shows it as waived with your reason. Open intents stay, and you can reopen the goal later.'
                : node.state === 'abandoned'
                ? 'The goal goes back to open so agents work toward it again. The waiver moves into its history.'
                : node.kind === 'intent'
                ? 'The intent goes back to open so an agent redoes it. Its result moves into its history, and the facts and findings it yielded are kept but marked superseded. A goal only this intent proved reopens too.'
                : 'The goal goes back to open so agents prove it again. Its proofs are kept.'}
            </DialogDescription>
          </DialogHeader>
          <Textarea
            autoFocus
            className="wrap-anywhere"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder={waive ? 'Why it is no longer a goal, for the report' : 'What was wrong, so the next agent knows what to redo'}
            aria-label="Reason"
          />
          <DialogFooter>
            <Button type="submit" disabled={!reason.trim() || send.isPending}>
              {waive ? 'Waive' : 'Reopen'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function NodeLink({ node, onSelect }: { node: GraphNode; onSelect: (id: number) => void }) {
  const { icon: Icon, label } = KINDS[node.kind]
  return (
    <li>
      <button
        type="button"
        onClick={() => onSelect(node.id)}
        className="flex w-full items-start gap-2 rounded-md px-2 py-1.5 text-left text-sm transition-colors hover:bg-accent @max-xl/graph:py-2.5"
      >
        <Icon aria-label={label} className={`tone-${toneOf(node)} mt-0.5 size-4 shrink-0 text-(--tone)`} />
        <span className="line-clamp-2 min-w-0 flex-1 break-words">{nodeText(node)}</span>
      </button>
    </li>
  )
}

const pillClass = 'inline-flex items-center gap-1 rounded-md border border-border px-2 py-1 text-xs text-foreground transition-colors hover:bg-accent'

export function DetailDrawer({ node, edges, allNodes, open = true, takeFocus = false, onClose, onSelectNode }: Props) {
  const [asking, setAsking] = useState(false)
  // Set on click, since the node changes state while the dialog is still open.
  const [waiving, setWaiving] = useState(false)
  const panel = useRef<HTMLElement>(null)
  const body = useRef<HTMLDivElement>(null)
  const payload = node.payload
  const priorityKeys = ['name', 'title', 'text', 'summary', 'evidence', 'description']
  const shownElsewhere = ['severity', 'asset_ids', 'finding_id', 'asset_id', 'superseded_by_reopen']
  const shownKeys = new Set([...priorityKeys, ...shownElsewhere, ...(node.kind === 'finding' ? ['location'] : [])])
  const otherKeys = Object.keys(payload).filter((k) => !shownKeys.has(k))

  useEffect(() => {
    if (body.current) body.current.scrollTop = 0
    if (open && takeFocus) panel.current?.focus({ preventScroll: true })
  }, [node.id, open, takeFocus])

  const { ledHere, cameOfIt } = useMemo(() => {
    const byId = new Map(allNodes.map((n) => [n.id, n]))
    const ancestors = ancestorsOf(String(node.id), edges.map((e) => ({ source: String(e.from), target: String(e.to) })))
    return {
      ledHere: allNodes.filter((n) => ancestors.has(String(n.id)) && n.state !== 'origin'),
      cameOfIt: OUTGOING.map(([rel, label]) => ({
        label,
        nodes: edges.filter((e) => e.from === node.id && e.rel === rel).flatMap((e) => byId.get(e.to) ?? []),
      })).filter((group) => group.nodes.length > 0),
    }
  }, [node.id, edges, allNodes])

  const assetIds = [
    ...(typeof payload.asset_id === 'number' ? [payload.asset_id] : []),
    ...(Array.isArray(payload.asset_ids) ? payload.asset_ids.filter((id) => typeof id === 'number') : []),
  ]
  const findingId = typeof payload.finding_id === 'number' ? payload.finding_id : null
  const badge = badgeOf(node)
  const { icon: Icon, label: kindLabel } = KINDS[node.kind]

  return (
    <aside
      ref={panel}
      tabIndex={-1}
      aria-label={`${kindLabel} ${node.id}`}
      className={cn(
        'absolute z-20 flex flex-col bg-card text-card-foreground shadow-xl duration-200 ease-out outline-none!',
        'inset-y-0 right-0 w-[360px] border-l border-border',
        '@max-xl/graph:inset-x-0 @max-xl/graph:top-auto @max-xl/graph:h-[55%] @max-xl/graph:w-full @max-xl/graph:rounded-t-xl @max-xl/graph:border-t @max-xl/graph:border-l-0',
        open
          ? 'animate-in fade-in slide-in-from-right-8 @max-xl/graph:slide-in-from-right-0 @max-xl/graph:slide-in-from-bottom-8'
          : 'pointer-events-none animate-out fade-out slide-out-to-right-8 fill-mode-forwards duration-150 @max-xl/graph:slide-out-to-right-0 @max-xl/graph:slide-out-to-bottom-8',
      )}
    >
      <div className="flex items-center gap-2 border-b border-border py-2 pr-2 pl-4">
        <Icon className={`tone-${toneOf(node)} size-4 shrink-0 text-(--tone)`} />
        <h2 className="text-sm font-medium">{kindLabel}</h2>
        <span className="text-xs text-muted-foreground tabular-nums">#{node.id}</span>
        {badge && <StatusBadge {...badge} />}
        <Button variant="ghost" size="icon" className="ml-auto @max-xl/graph:size-10" onClick={onClose} aria-label="Close detail panel">
          <X />
        </Button>
      </div>
      <div ref={body} className="flex-1 overflow-y-auto px-4 py-3">
        {typeof payload.superseded_by_reopen === 'number' && (
          <p className="mb-3 rounded-md border border-amber-500/20 bg-amber-500/10 px-2 py-1.5 text-xs text-amber-700 dark:text-amber-400">
            Superseded: intent #{payload.superseded_by_reopen} was reopened for a redo.
          </p>
        )}
        <dl>
          {priorityKeys.map((key) => (
            <PayloadField key={key} label={key} value={payload[key]} />
          ))}
          {node.kind === 'finding' && (
            <PayloadField label="endpoint" value={formatLocation(payload.location as FindingLocation | undefined)} />
          )}
          {node.origin && <PayloadField label="origin" value={node.origin} />}
          {otherKeys.map((key) => (
            <PayloadField key={key} label={key === 'vulnclass' ? 'vulnerability class' : key} value={payload[key]} />
          ))}
        </dl>

        {(canReopen(node) || canWaive(node) || findingId !== null || assetIds.length > 0) && (
          <div className="mt-3 flex flex-wrap items-center gap-1.5">
            {(canReopen(node) || canWaive(node)) && (
              <Button variant="outline" size="sm" onClick={() => { setWaiving(canWaive(node)); setAsking(true) }}>
                {canWaive(node) ? <Ban /> : <RotateCcw />}
                {canWaive(node) ? 'Waive' : 'Reopen'}
              </Button>
            )}
            {findingId !== null && (
              <Link to={`/findings?id=${findingId}`} className={pillClass}>
                <ExternalLink size={12} />
                Finding #{findingId}
              </Link>
            )}
            {assetIds.map((id) => (
              <Link key={id} to={`/assets?id=${id}`} className={pillClass}>
                <ExternalLink size={12} />
                Asset #{id}
              </Link>
            ))}
          </div>
        )}

        {ledHere.length > 0 && (
          <section className="mt-4 border-t border-border pt-3">
            <h3 className="mb-1 text-xs font-semibold text-muted-foreground">What led here</h3>
            <ol className="-mx-2">
              {ledHere.map((n) => <NodeLink key={n.id} node={n} onSelect={onSelectNode} />)}
            </ol>
          </section>
        )}
        {cameOfIt.map((group) => (
          <section key={group.label} className="mt-4 border-t border-border pt-3">
            <h3 className="mb-1 text-xs font-semibold text-muted-foreground">{group.label}</h3>
            <ul className="-mx-2">
              {group.nodes.map((n) => <NodeLink key={n.id} node={n} onSelect={onSelectNode} />)}
            </ul>
          </section>
        ))}
      </div>
      <ReasonDialog key={node.id} node={node} waive={waiving} open={asking} onOpenChange={setAsking} />
    </aside>
  )
}
