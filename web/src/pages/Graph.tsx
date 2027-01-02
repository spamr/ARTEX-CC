import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { GitBranch, RotateCcw, TriangleAlert } from 'lucide-react'
import { toast } from 'sonner'
import { GraphSkeleton } from '../components/skeletons/GraphSkeleton'
import { DetailDrawer } from '../components/graph/DetailDrawer'
import { GraphCanvas, type CanvasHandle } from '../components/graph/GraphCanvas'
import { FilterBar, FilterButton, GraphSearch } from '../components/graph/GraphToolbar'
import { NodeCard, NodePreview } from '../components/graph/NodeCard'
import { KINDS, KIND_ORDER, describeNode, nodeText, toneOf, type NodeKind } from '../components/graph/kinds'
import { lineageOf } from '../components/graph/lineage'
import { Button } from '../components/ui/button'
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from '../components/ui/empty'
import { useGraphData } from '../hooks/useGraphData'
import type { GraphNode } from '../lib/types'

type Filter = NodeKind | 'running' | 'open' | 'blocked' | null

const DRAWER_EXIT_MS = 150

function passes(node: GraphNode, filter: Filter): boolean {
  if (filter === null) return true
  if (filter === 'running' || filter === 'open' || filter === 'blocked') return node.kind === 'intent' && node.state === filter
  return node.kind === filter
}

function matchesQuery(node: GraphNode, query: string): boolean {
  const p = node.payload
  const haystack = [`#${node.id}`, nodeText(node), p.text, p.summary, p.vulnclass, p.name, node.kind, node.state]
  return haystack.filter(Boolean).join(' ').toLowerCase().includes(query)
}

export function GraphPage() {
  const { data, loading, error, fetchGraph } = useGraphData()
  const [searchParams, setSearchParams] = useSearchParams()
  const focusParam = searchParams.get('focus') ?? searchParams.get('node')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [drawerId, setDrawerId] = useState<string | null>(null)
  const [focusDrawer, setFocusDrawer] = useState(false)
  const [previewId, setPreviewId] = useState<string | null>(null)
  const [query, setQuery] = useState('')
  const [filter, setFilter] = useState<Filter>(null)
  const [markedId, setMarkedId] = useState<string | null>(null)
  const canvas = useRef<CanvasHandle>(null)
  const page = useRef<HTMLDivElement>(null)

  const byId = useMemo(() => new Map(data.nodes.map((n) => [String(n.id), n])), [data.nodes])

  const nodes = useMemo(
    () => data.nodes.map((n) => ({ id: String(n.id), data: n, label: describeNode(n), tone: toneOf(n) })),
    [data.nodes],
  )
  const edges = useMemo(
    () => data.edges.map((e) => ({
      id: `${e.from}-${e.rel}-${e.to}`,
      source: String(e.from),
      target: String(e.to),
      className: e.rel === 'proves'
        ? 'edge-proves'
        : byId.get(String(e.to))?.kind === 'intent' && byId.get(String(e.to))?.state === 'running' ? 'edge-live' : undefined,
    })),
    [data.edges, byId],
  )

  const summary = useMemo(() => {
    const count = (f: Filter) => data.nodes.filter((n) => passes(n, f)).length
    return {
      kinds: KIND_ORDER.map((kind) => ({ kind, count: count(kind) })),
      running: count('running'),
      open: count('open'),
      blocked: count('blocked'),
      goals: count('goal'),
      goalsMet: data.nodes.filter((n) => n.kind === 'goal' && (n.state === 'met' || n.state === 'proven')).length,
      goalsWaived: data.nodes.filter((n) => n.kind === 'goal' && n.state === 'abandoned').length,
    }
  }, [data.nodes])

  const matches = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q && filter === null) return null
    return data.nodes.filter((n) => passes(n, filter) && (!q || matchesQuery(n, q))).map((n) => String(n.id))
  }, [data.nodes, query, filter])

  const lit = useMemo(() => {
    if (selectedId) return lineageOf(selectedId, edges)
    if (matches) return matches.length > 0 ? new Set(matches) : null
    return previewId ? lineageOf(previewId, edges) : null
  }, [selectedId, matches, previewId, edges])

  const home = useMemo(() => {
    const running = data.nodes.filter((n) => passes(n, 'running'))
    return (running.length > 0 ? running : data.nodes.slice(-1)).map((n) => String(n.id))
  }, [data.nodes])

  const select = useCallback((id: string | null, opts?: { keyboard: boolean }) => {
    setSelectedId(id)
    if (id) setDrawerId(id)
    setFocusDrawer(!!opts?.keyboard)
  }, [])

  useEffect(() => {
    if (selectedId) return
    const timer = setTimeout(() => setDrawerId(null), DRAWER_EXIT_MS)
    return () => clearTimeout(timer)
  }, [selectedId])

  const close = useCallback(() => {
    const id = selectedId
    select(null)
    page.current?.querySelector<HTMLElement>(`.react-flow__node[data-id="${id}"]`)?.focus({ preventScroll: true })
  }, [selectedId, select])

  useEffect(() => {
    if (!selectedId) return
    function onKey(e: KeyboardEvent) {
      if (e.key === 'Escape' && !e.defaultPrevented) close()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [selectedId, close])

  useEffect(() => {
    if (!focusParam || loading || error) return
    let stale = false
    const finish = () => setSearchParams((prev) => {
      const next = new URLSearchParams(prev)
      next.delete('focus')
      next.delete('node')
      return next
    }, { replace: true })

    if (byId.has(focusParam)) {
      select(focusParam)
      canvas.current?.focus([focusParam])
      finish()
      return
    }
    // The link can be newer than the cached graph, so look again before giving up.
    void fetchGraph().then((res) => {
      if (stale || res.data?.nodes.some((n) => String(n.id) === focusParam)) return
      toast.error(`Node #${focusParam} is not in this engagement's graph`)
      finish()
    })
    return () => { stale = true }
  }, [focusParam, loading, error, byId, fetchGraph, select, setSearchParams])

  function search(next: string) {
    setQuery(next)
    setMarkedId(null)
    if (selectedId) select(null)
  }

  function toggleFilter(next: Filter, jump = false) {
    const value = filter === next ? null : next
    setFilter(value)
    setMarkedId(null)
    if (selectedId) select(null)
    if (value && jump) canvas.current?.focus(data.nodes.filter((n) => passes(n, value)).map((n) => String(n.id)))
  }

  function clearSearch() {
    setQuery('')
    setFilter(null)
    setMarkedId(null)
  }

  function step(direction: 1 | -1) {
    if (!matches || matches.length === 0) return
    const at = markedId ? matches.indexOf(markedId) : -1
    const next = at === -1 && direction === -1 ? matches.length - 1 : (at + direction + matches.length) % matches.length
    setMarkedId(matches[next])
    canvas.current?.focus([matches[next]])
    if (selectedId) select(null)
  }

  if (loading) {
    return <div className="h-full [&>div]:bg-transparent"><GraphSkeleton /></div>
  }

  if (data.nodes.length === 0) {
    return (
      <div className="flex h-full p-4">
        {error ? (
          <Empty role="alert">
            <EmptyHeader>
              <EmptyMedia variant="icon"><TriangleAlert /></EmptyMedia>
              <EmptyTitle>The graph could not be loaded</EmptyTitle>
              <EmptyDescription>Check that the ARTEX server is running, then try again. The request failed with: {error}</EmptyDescription>
            </EmptyHeader>
            <EmptyContent>
              <Button variant="outline" onClick={() => fetchGraph()}><RotateCcw />Try again</Button>
            </EmptyContent>
          </Empty>
        ) : (
          <Empty>
            <EmptyHeader>
              <EmptyMedia variant="icon"><GitBranch /></EmptyMedia>
              <EmptyTitle>Nothing on the graph yet</EmptyTitle>
              <EmptyDescription>
                Goals, intents, facts and findings appear here as agents work. Start a chat to put an agent on the engagement.
              </EmptyDescription>
            </EmptyHeader>
            <EmptyContent>
              <Button asChild><Link to="/chat">Open chat</Link></Button>
            </EmptyContent>
          </Empty>
        )}
      </div>
    )
  }

  const drawerNode = drawerId ? byId.get(drawerId) : undefined

  return (
    <div ref={page} className="@container/graph relative h-full w-full overflow-hidden">
      <GraphCanvas
        ref={canvas}
        nodes={nodes}
        edges={edges}
        card={NodeCard}
        home={home}
        lit={lit}
        selectedId={selectedId}
        markedId={markedId}
        panelOpen={selectedId !== null}
        onSelect={select}
        onPreview={setPreviewId}
        renderPreview={(id) => {
          const node = byId.get(id)
          return node && <NodePreview node={node} />
        }}
        toolbar={(
          <>
            <FilterBar label="Progress">
              {summary.goals > 0 && (
                <FilterButton pressed={filter === 'goal'} onClick={() => toggleFilter('goal', true)}>
                  <span className="tabular-nums">{summary.goalsMet} of {summary.goals}</span> goals met{summary.goalsWaived > 0 && `, ${summary.goalsWaived} waived`}
                </FilterButton>
              )}
              <FilterButton pressed={filter === 'running'} onClick={() => toggleFilter('running', true)}>
                <span className={summary.running > 0 ? 'size-2 rounded-full bg-blue-500' : 'size-2 rounded-full bg-muted-foreground/40'} />
                <span className="tabular-nums">{summary.running}</span> running
              </FilterButton>
              <FilterButton pressed={filter === 'open'} onClick={() => toggleFilter('open', true)}>
                <span className="tabular-nums">{summary.open}</span> open
              </FilterButton>
              {summary.blocked > 0 && (
                <FilterButton pressed={filter === 'blocked'} onClick={() => toggleFilter('blocked', true)}>
                  <span className="size-2 rounded-full bg-red-500" />
                  <span className="tabular-nums">{summary.blocked}</span> blocked
                </FilterButton>
              )}
            </FilterBar>
            <GraphSearch
              query={query}
              onQueryChange={search}
              matches={matches?.length ?? null}
              current={markedId && matches ? matches.indexOf(markedId) : -1}
              onStep={step}
              onClear={clearSearch}
            />
            {error && (
              <div role="alert" className="flex h-9 items-center gap-2 rounded-lg border border-border bg-card pl-2.5 pr-1 text-xs shadow-sm">
                <TriangleAlert className="size-3.5 text-amber-600 dark:text-amber-400" />
                Could not refresh. Showing the last graph received.
                <Button variant="ghost" size="sm" onClick={() => fetchGraph()}>Retry</Button>
              </div>
            )}
          </>
        )}
        legend={(
          <FilterBar label="Filter by type" className="overflow-x-auto">
            {summary.kinds.map(({ kind, count }) => {
              const { label, plural, icon: Icon } = KINDS[kind]
              return (
                <FilterButton key={kind} pressed={filter === kind} onClick={() => toggleFilter(kind)} label={`${count} ${count === 1 ? label : plural}`}>
                  <Icon className={`tone-${kind === 'finding' ? 'severity-critical' : kind} size-3.5 text-(--tone)`} />
                  <span className="hidden @3xl/graph:inline">{plural}</span>
                  <span className="tabular-nums">{count}</span>
                </FilterButton>
              )
            })}
          </FilterBar>
        )}
      />
      {drawerNode && (
        <DetailDrawer
          node={drawerNode}
          edges={data.edges}
          allNodes={data.nodes}
          open={selectedId !== null}
          takeFocus={focusDrawer}
          onClose={close}
          onSelectNode={(id) => select(String(id), { keyboard: true })}
        />
      )}
    </div>
  )
}

export default GraphPage
