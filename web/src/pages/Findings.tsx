import { ChevronDown, Copy, ExternalLink, GitBranch, SearchX, Shield, X } from 'lucide-react'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { CallbackEvidence } from '../components/CallbackEvidence'
import { EmptyState, ErrorNotice } from '../components/DataStates'
import { ExportDropdown } from '../components/ExportDropdown'
import FindingsTimeline from '../components/FindingsTimeline'
import { Page, PageHeader } from '../components/layout/PageHeader'
import { LiveValue } from '../components/LiveValue'
import { ScrollTable } from '../components/ScrollTable'
import { SearchField } from '../components/SearchField'
import { SortHead, type SortDir } from '../components/SortHead'
import { StatusBadge } from '../components/StatusBadge'
import { TimeAgo } from '../components/TimeAgo'
import { Badge, severityVariant } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Checkbox } from '../components/ui/checkbox'
import { Select } from '../components/ui/select'
import { Skeleton } from '../components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/table'
import { TableSkeleton } from '../components/skeletons/TableSkeleton'
import { useFindingDetail, useFindings } from '../hooks/useFindings'
import { freshRow, useFreshIds } from '../hooks/useFreshIds'
import { useParamSync } from '../hooks/useParamSync'
import { toast } from 'sonner'
import { copyText } from '../lib/clipboard'
import { downloadFile, exportCSV, exportJSON } from '../lib/export'
import { compareSeverity, generateReport } from '../lib/report'
import type { Finding, FindingDetail, Severity } from '../lib/types'
import { formatLocation } from '../lib/format'
import { selectedRow, severityFill } from '../lib/status'
import { cn, formatBytes, formatHostPort } from '../lib/utils'

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

const foundAt = (f: Finding) => (f as Finding & { created_at?: string }).created_at

function SeverityFilter({
  counts,
  total,
  active,
  onChange,
}: {
  counts: Record<Severity, number> | undefined
  total: number | undefined
  active: Severity | null
  onChange: (severity: Severity | null) => void
}) {
  return (
    <div className="space-y-2">
      <div role="group" aria-label="Filter by severity" className="grid grid-cols-3 gap-2 sm:grid-cols-6">
        {([null, ...SEVERITIES] as const).map(sev => {
          const count = sev ? counts?.[sev] : total
          const on = active === sev
          return (
            <button
              key={sev ?? 'all'}
              type="button"
              aria-pressed={on}
              onClick={() => onChange(on ? null : sev)}
              className={cn(
                'flex items-baseline justify-between gap-1 rounded-lg border bg-card px-2 py-2 text-left transition-colors duration-150 sm:px-3',
                on ? 'border-foreground/60 bg-muted ring-1 ring-foreground/60' : 'border-border hover:bg-muted/60',
              )}
            >
              <span className={cn('flex min-w-0 items-center gap-1.5 text-xs sm:text-sm', on ? 'font-medium text-foreground' : 'text-muted-foreground')}>
                {sev && <span aria-hidden="true" className={cn('size-2 shrink-0 rounded-full', severityFill[sev])} />}
                <span className="truncate">{sev ? sev[0].toUpperCase() + sev.slice(1) : 'All'}</span>
              </span>
              <span className={cn('text-xl leading-none font-semibold', count ? 'text-foreground' : 'text-muted-foreground')}>
                <LiveValue value={count} />
              </span>
            </button>
          )
        })}
      </div>
      <div aria-hidden="true" className="flex h-1.5 gap-px overflow-hidden rounded-full bg-muted">
        {counts &&
          SEVERITIES.filter(sev => counts[sev] > 0).map(sev => (
            <div
              key={sev}
              className={cn(severityFill[sev], 'transition-opacity duration-150', active && active !== sev && 'opacity-30')}
              style={{ flexGrow: counts[sev] }}
            />
          ))}
      </div>
    </div>
  )
}

type SortField = 'severity' | 'id'

export default function Findings() {
  const { data, isLoading, error, refetch } = useFindings()
  const findings = useMemo(() => data ?? [], [data])
  const [searchParams] = useSearchParams()
  const [severityFilter, setSeverityFilter] = useState<Severity | null>(
    () => SEVERITIES.find(s => s === searchParams.get('severity')) ?? null,
  )
  const [statusFilter, setStatusFilter] = useState(() => searchParams.get('status') ?? '')
  const [search, setSearch] = useState(() => searchParams.get('q') ?? '')
  const [sortField, setSortField] = useState<SortField>(() => {
    const param = searchParams.get('sort')
    if (param === 'severity' || param === 'id') return param
    return 'severity'
  })
  const [sortDir, setSortDir] = useState<SortDir>(() => {
    const param = searchParams.get('dir')
    if (param === 'asc' || param === 'desc') return param
    return 'asc'
  })
  const [selectedId, setSelectedId] = useState<number | null>(() => {
    const idParam = searchParams.get('id')
    if (idParam) {
      const parsed = Number(idParam)
      if (Number.isFinite(parsed)) return parsed
    }
    return null
  })
  const [showTimeline, setShowTimeline] = useState(true)
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set())

  useEffect(() => {
    setSelectedIds(new Set())
  }, [severityFilter, statusFilter, search])

  useParamSync({
    id: selectedId === null ? '' : String(selectedId),
    sort: sortField === 'severity' ? '' : sortField,
    dir: sortDir === 'asc' ? '' : sortDir,
    severity: severityFilter ?? '',
    status: statusFilter,
    q: search,
  })

  // A link to a finding can arrive while this page is already open.
  const linkedId = Number(searchParams.get('id'))
  useEffect(() => {
    if (linkedId) setSelectedId(linkedId)
  }, [linkedId])

  const detail = useFindingDetail(selectedId)

  const fresh = useFreshIds(useMemo(() => data?.map(f => f.id), [data]))

  const counts = useMemo(() => {
    if (!data) return undefined
    const c: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
    for (const f of data) if (f.severity in c) c[f.severity]++
    return c
  }, [data])

  const filtered = useMemo(() => {
    let list = findings
    if (severityFilter) list = list.filter(f => f.severity === severityFilter)
    if (statusFilter) {
      const s = statusFilter.toLowerCase()
      list = list.filter(f => {
        if (s === 'dismissed') return f.dismissed
        return f.status.toLowerCase() === s
      })
    }
    if (search) {
      const q = search.toLowerCase()
      list = list.filter(
        f => f.vulnclass.toLowerCase().includes(q) || f.summary.toLowerCase().includes(q) ||
          formatLocation(f.location).toLowerCase().includes(q),
      )
    }
    const dir = sortDir === 'asc' ? 1 : -1
    return [...list].sort((a, b) => {
      if (sortField === 'severity') return compareSeverity(a.severity, b.severity, dir)
      return dir * (a.id - b.id)
    })
  }, [findings, severityFilter, statusFilter, search, sortField, sortDir])

  const hasFilters = severityFilter !== null || statusFilter !== '' || search !== ''
  const clearFilters = () => {
    setSeverityFilter(null)
    setStatusFilter('')
    setSearch('')
  }

  const toggleSort = useCallback(
    (field: SortField) => {
      if (sortField === field) setSortDir(d => (d === 'asc' ? 'desc' : 'asc'))
      else {
        setSortField(field)
        setSortDir('asc')
      }
    },
    [sortField],
  )

  useEffect(() => {
    function handleKey(e: KeyboardEvent) {
      if (e.defaultPrevented) return
      const tag = (e.target as HTMLElement).tagName
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return
      if (e.key === 'Escape' && selectedId !== null) {
        setSelectedId(null)
        return
      }
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        if (filtered.length === 0) return
        e.preventDefault()
        const currentIdx = selectedId !== null ? filtered.findIndex(f => f.id === selectedId) : -1
        let nextIdx: number
        if (e.key === 'ArrowDown') {
          nextIdx = currentIdx < filtered.length - 1 ? currentIdx + 1 : currentIdx
        } else {
          nextIdx = currentIdx > 0 ? currentIdx - 1 : 0
        }
        const nextId = filtered[nextIdx].id
        setSelectedId(nextId)
        document.querySelector(`[data-row-id="${nextId}"]`)?.scrollIntoView({ block: 'nearest' })
      }
    }
    document.addEventListener('keydown', handleKey)
    return () => document.removeEventListener('keydown', handleKey)
  }, [selectedId, filtered])

  const toggleSelected = (id: number) =>
    setSelectedIds(prev => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })

  return (
    <Page>
      <PageHeader
        title="Findings"
        actions={
          <ExportDropdown
            disabled={filtered.length === 0}
            options={[
              { label: 'Export CSV', onClick: () => { exportCSV(filtered, 'findings.csv'); toast.success('Exported as CSV') } },
              { label: 'Export JSON', onClick: () => { exportJSON(filtered, 'findings.json'); toast.success('Exported as JSON') } },
              {
                label: 'Generate report',
                onClick: () => {
                  downloadFile(generateReport(filtered), 'findings-report.md', 'text/markdown')
                  toast.success('Report downloaded as Markdown')
                },
              },
            ]}
          />
        }
      />

      {error && <ErrorNotice what="findings" error={error} stale={!!data} onRetry={() => refetch()} />}

      {(isLoading || data) && (
        <SeverityFilter counts={counts} total={data?.length} active={severityFilter} onChange={setSeverityFilter} />
      )}

      {isLoading && (
        <>
          <Skeleton className="h-8 w-full sm:max-w-sm" />
          <TableSkeleton label="Loading findings" columns={5} rows={8} />
        </>
      )}

      {data && data.length === 0 && (
        <EmptyState
          icon={Shield}
          title="No findings yet"
          description="Findings appear here as agents report them. Start or check on an agent in Chat."
          action={
            <Button variant="outline" size="sm" asChild>
              <Link to="/chat">Open Chat</Link>
            </Button>
          }
        />
      )}

      {data && data.length > 0 && (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <SearchField value={search} onChange={setSearch} placeholder="Search vulnclass, summary or endpoint..." />
            <Select value={statusFilter} onChange={e => setStatusFilter(e.target.value)} className="w-36" aria-label="Status">
              <option value="">All statuses</option>
              <option value="confirmed">Confirmed</option>
              <option value="pending">Pending</option>
              <option value="lead">Lead</option>
              <option value="dismissed">Dismissed</option>
            </Select>
            {hasFilters && (
              <Button variant="ghost" size="sm" onClick={clearFilters}>
                <X /> Clear filters
              </Button>
            )}
          </div>

          {findings.length >= 2 && (
            <div>
              <button
                type="button"
                aria-expanded={showTimeline}
                onClick={() => setShowTimeline(v => !v)}
                className="flex items-center gap-1.5 rounded text-sm font-medium text-muted-foreground hover:text-foreground"
              >
                <ChevronDown className={cn('size-4 transition-transform duration-150', !showTimeline && '-rotate-90')} />
                Timeline
              </button>
              {showTimeline &&
                (filtered.length >= 2 ? (
                  <FindingsTimeline findings={filtered} onSelect={setSelectedId} className="mt-1 h-24" />
                ) : (
                  <p className="mt-1 flex h-24 items-center justify-center text-xs text-muted-foreground">
                    The timeline needs at least two matching findings.
                  </p>
                ))}
            </div>
          )}

          <div className="flex items-start gap-4">
            <div className="@container min-w-0 flex-1 space-y-2">
              <div className="flex h-7 items-center gap-1 text-xs text-muted-foreground">
                {selectedIds.size > 0 ? (
                  <>
                    <span className="mr-1 font-medium text-foreground">{selectedIds.size} selected</span>
                    <Button
                      variant="outline"
                      size="xs"
                      onClick={async () => {
                        const ids = [...selectedIds].sort((a, b) => a - b).join(', ')
                        if (await copyText(ids)) toast.success('Finding IDs copied')
                      }}
                    >
                      Copy IDs
                    </Button>
                    <Button
                      variant="outline"
                      size="xs"
                      onClick={() => {
                        exportCSV(filtered.filter(f => selectedIds.has(f.id)), 'selected-findings.csv')
                        toast.success('Exported selected findings')
                      }}
                    >
                      Export selected
                    </Button>
                    <Button variant="ghost" size="xs" onClick={() => setSelectedIds(new Set())}>
                      Deselect
                    </Button>
                  </>
                ) : (
                  <span className="tabular-nums">
                    {hasFilters ? `${filtered.length} of ${findings.length} findings` : `${findings.length} findings`}
                  </span>
                )}
              </div>

              {filtered.length === 0 ? (
                <EmptyState
                  icon={SearchX}
                  title="No findings match these filters"
                  className="border"
                  action={
                    <Button variant="outline" size="sm" onClick={clearFilters}>
                      Clear filters
                    </Button>
                  }
                />
              ) : (
                <ScrollTable>
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="w-9 pl-3">
                          <Checkbox
                            aria-label="Select all findings"
                            checked={selectedIds.size === 0 ? false : selectedIds.size === filtered.length ? true : 'indeterminate'}
                            onCheckedChange={on => setSelectedIds(on === true ? new Set(filtered.map(f => f.id)) : new Set())}
                          />
                        </TableHead>
                        <SortHead label="Severity" dir={sortField === 'severity' ? sortDir : null} onToggle={() => toggleSort('severity')} className="w-24" />
                        <TableHead className="hidden w-36 @2xl:table-cell">Class</TableHead>
                        <TableHead>Summary</TableHead>
                        <TableHead className="hidden w-24 @lg:table-cell">Status</TableHead>
                        <TableHead className="hidden w-20 @3xl:table-cell">Found</TableHead>
                        <SortHead label="ID" dir={sortField === 'id' ? sortDir : null} onToggle={() => toggleSort('id')} className="hidden w-16 text-right @lg:table-cell" />
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filtered.map(f => (
                        <TableRow
                          key={f.id}
                          data-row-id={f.id}
                          className={cn('cursor-pointer', selectedId === f.id && selectedRow, fresh.has(f.id) && freshRow)}
                          onClick={() => setSelectedId(selectedId === f.id ? null : f.id)}
                        >
                          <TableCell className="cursor-default pl-3" onClick={e => e.stopPropagation()}>
                            <Checkbox
                              aria-label={`Select finding ${f.id}`}
                              checked={selectedIds.has(f.id)}
                              onCheckedChange={() => toggleSelected(f.id)}
                            />
                          </TableCell>
                          <TableCell>
                            <Badge variant={severityVariant(f.severity)}>{f.severity}</Badge>
                          </TableCell>
                          <TableCell className="hidden max-w-36 truncate font-medium text-foreground @2xl:table-cell" title={f.vulnclass}>
                            {f.vulnclass}
                          </TableCell>
                          <TableCell className="w-full max-w-0">
                            <button
                              type="button"
                              aria-expanded={selectedId === f.id}
                              title={f.summary}
                              className="line-clamp-2 w-full rounded text-left whitespace-normal text-foreground -outline-offset-2 @lg:line-clamp-1"
                            >
                              {f.summary}
                            </button>
                            <div className="flex min-w-0 gap-2 text-xs text-muted-foreground">
                              <span className="shrink-0 font-medium @2xl:hidden">{f.vulnclass}</span>
                              {f.location && (
                                <span className="truncate font-mono" title={formatLocation(f.location)}>{formatLocation(f.location)}</span>
                              )}
                            </div>
                          </TableCell>
                          <TableCell className="hidden @lg:table-cell">
                            <StatusText finding={f} />
                          </TableCell>
                          <TableCell className="hidden text-xs text-muted-foreground @3xl:table-cell">
                            {foundAt(f) && <TimeAgo ts={foundAt(f)!} />}
                          </TableCell>
                          <TableCell className="hidden text-right font-mono text-muted-foreground @lg:table-cell">{f.id}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </ScrollTable>
              )}
            </div>

            {selectedId !== null && (
              <aside
                aria-label="Finding details"
                className={cn(
                  'fixed inset-0 z-40 animate-in overflow-y-auto border-l-4 bg-background duration-200 ease-out fade-in slide-in-from-right-4',
                  'md:sticky md:inset-auto md:top-4 md:z-auto md:max-h-[calc(100dvh-8rem)] md:w-80 md:shrink-0 md:rounded-lg md:border md:border-l-4 md:bg-card lg:w-96',
                  detail.data ? severityEdge[detail.data.severity] : 'border-l-border',
                )}
              >
                <DetailPanel
                  id={selectedId}
                  detail={detail.data ?? null}
                  error={detail.error}
                  onRetry={() => detail.refetch()}
                  onClose={() => setSelectedId(null)}
                />
              </aside>
            )}
          </div>
        </>
      )}
    </Page>
  )
}

const severityEdge: Record<Severity, string> = {
  critical: 'border-l-rose-500',
  high: 'border-l-orange-500',
  medium: 'border-l-amber-500',
  low: 'border-l-blue-500',
  info: 'border-l-slate-400',
}

function StatusText({ finding }: { finding: Finding }) {
  const badge = finding.dismissed
    ? <StatusBadge domain="finding" value="ignored" />
    : <StatusBadge domain="finding" value={(finding.status || finding.state || '').toLowerCase()} />
  if (!finding.superseded_by_reopen) return badge
  return (
    <span className="inline-flex items-center gap-1">
      {badge}
      <Badge variant="medium" title={`Intent #${finding.superseded_by_reopen} was reopened for a redo`}>superseded</Badge>
    </span>
  )
}

function DetailPanel({
  id,
  detail,
  error,
  onRetry,
  onClose,
}: {
  id: number
  detail: FindingDetail | null
  error: Error | null
  onRetry: () => void
  onClose: () => void
}) {
  return (
      <div className="flex flex-col gap-4 p-4">
        <div className="flex items-center justify-between">
          {detail ? (
            <Badge variant={severityVariant(detail.severity)} className="text-sm">
              {detail.severity}
            </Badge>
          ) : (
            <span className="text-sm text-muted-foreground">Finding #{id}</span>
          )}
          <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="Close details" className="-mr-1.5 max-md:size-9">
            <X />
          </Button>
        </div>
        {detail ? (
          <DetailBody detail={detail} />
        ) : error ? (
          <ErrorNotice what={`finding #${id}`} error={error} onRetry={onRetry} />
        ) : (
          <div role="status" aria-label="Loading finding" className="space-y-4">
            <Skeleton className="h-6 w-40" />
            <Skeleton className="h-3 w-48" />
            <Skeleton className="h-16" />
            <Skeleton className="h-8 w-2/3" />
            <Skeleton className="h-20" />
          </div>
        )}
      </div>
  )
}

function DetailBody({ detail }: { detail: FindingDetail }) {
  return (
    <>
        <div>
          <h2 className="text-lg font-semibold text-foreground">{detail.vulnclass}</h2>
          <div className="mt-1 flex items-center gap-1.5">
            <span className="text-xs text-muted-foreground">Finding #{detail.id}</span>
            <button
              type="button"
              onClick={async () => {
                if (await copyText(String(detail.id))) toast.success('Finding ID copied')
              }}
              className="p-1 rounded hover:bg-accent text-muted-foreground hover:text-foreground transition-colors"
              title="Copy finding ID"
              aria-label="Copy finding ID"
            >
              <Copy className="h-3 w-3" />
            </button>
          </div>
          {detail.created_at && (
            <div className="text-xs text-muted-foreground">
              Discovered <TimeAgo ts={detail.created_at} />
              <span className="mx-1">&middot;</span>
              {new Date(detail.created_at).toLocaleString()}
            </div>
          )}
        </div>

        {detail.location && (
          <div>
            <h3 className="mb-1 text-xs font-semibold text-muted-foreground">Endpoint</h3>
            <p className="break-all font-mono text-sm text-foreground">{formatLocation(detail.location)}</p>
          </div>
        )}

        <div>
          <h3 className="mb-1 text-xs font-semibold text-muted-foreground">Summary</h3>
          <p className="text-sm leading-relaxed text-foreground">{detail.summary}</p>
        </div>

        <div className="flex gap-4">
          <div>
            <h3 className="mb-1 text-xs font-semibold text-muted-foreground">Status</h3>
            <StatusText finding={detail} />
          </div>
          {detail.state && (
            <div>
              <h3 className="mb-1 text-xs font-semibold text-muted-foreground">State</h3>
              <span className="text-sm text-foreground">{detail.state}</span>
            </div>
          )}
          {detail.node_id && (
            <div>
              <h3 className="mb-1 text-xs font-semibold text-muted-foreground">Node</h3>
              <div className="flex items-center gap-1.5">
                <span className="font-mono text-sm text-foreground">{detail.node_id}</span>
              </div>
              <Link
                to={`/graph?focus=${detail.node_id}`}
                className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-emerald-500 transition-colors mt-1"
              >
                <GitBranch className="h-3 w-3" />
                View in graph
              </Link>
            </div>
          )}
        </div>

        {detail.dismissed && (
          <div>
            <h3 className="mb-1 text-xs font-semibold text-muted-foreground">Dismiss reason</h3>
            <p className="text-sm text-muted-foreground">{detail.dismiss_reason || 'No reason given'}</p>
          </div>
        )}

        {detail.superseded_by_reopen ? (
          <div>
            <h3 className="mb-1 text-xs font-semibold text-muted-foreground">Superseded</h3>
            <p className="text-sm text-muted-foreground">
              Intent{' '}
              <Link to={`/graph?focus=${detail.superseded_by_reopen}`} className="font-mono hover:text-emerald-500">
                #{detail.superseded_by_reopen}
              </Link>{' '}
              that produced this finding was reopened for a redo.
            </p>
          </div>
        ) : null}

        {detail.merged_into > 0 && (
          <div>
            <h3 className="mb-1 text-xs font-semibold text-muted-foreground">Merged into</h3>
            <span className="font-mono text-sm text-foreground">#{detail.merged_into}</span>
          </div>
        )}

        {detail.traffic_bindings && detail.traffic_bindings.length > 0 && (
          <div>
            <h3 className="mb-2 text-xs font-semibold text-muted-foreground">
              Traffic evidence ({detail.traffic_bindings.length})
            </h3>
            <div className="flex flex-col gap-2">
              {detail.traffic_bindings.map(tb => (
                <Link
                  key={tb.id}
                  to={`/traffic?selected=${tb.snapshot_id}`}
                  className="flex items-center gap-2 rounded-md border border-border bg-muted px-3 py-2 text-sm transition-colors hover:border-foreground/30"
                >
                  <ExternalLink className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                  <div className="min-w-0 flex-1">
                    <span className="font-mono text-foreground">{tb.snapshot_id}</span>
                    {tb.role && (
                      <Badge variant="default" className="ml-2">
                        {tb.role}
                      </Badge>
                    )}
                    {tb.tcp_stream && (
                      <p className="mt-0.5 text-xs text-muted-foreground">
                        TCP <span className="font-mono">{formatHostPort(tb.tcp_stream.host, tb.tcp_stream.port)}</span>, {formatBytes(tb.tcp_stream.c2s_bytes)} sent, {formatBytes(tb.tcp_stream.s2c_bytes)} received
                        {tb.tcp_stream.truncated && ', truncated'}
                      </p>
                    )}
                    {tb.missing && <p className="mt-0.5 text-xs text-destructive">Not in this server&apos;s recorded traffic</p>}
                    {tb.note && <p className="mt-0.5 truncate text-xs text-muted-foreground">{tb.note}</p>}
                  </div>
                </Link>
              ))}
            </div>
          </div>
        )}

        {detail.evidence_bindings && detail.evidence_bindings.length > 0 && (
          <div>
            <h3 className="mb-2 text-xs font-semibold text-muted-foreground">
              Captured evidence ({detail.evidence_bindings.length})
            </h3>
            <div className="flex flex-col gap-2">
              {detail.evidence_bindings.map(eb => (
                <div
                  key={eb.id}
                  className="flex items-center gap-2 rounded-md border border-border bg-muted px-3 py-2 text-sm"
                >
                  <div className="min-w-0 flex-1">
                    <span className="font-mono text-foreground">{eb.evidence_id}</span>
                    {eb.role && (
                      <Badge variant="default" className="ml-2">
                        {eb.role}
                      </Badge>
                    )}
                    <div className="mt-0.5 flex items-center gap-2 text-xs text-muted-foreground">
                      <span className="min-w-0 truncate font-mono">
                        {eb.capture_command
                          ? `$ ${eb.capture_command}`
                          : 'Output of a command captured in this engagement'}
                      </span>
                      {eb.capture_exit_code !== undefined && (
                        <span
                          className={
                            eb.capture_exit_code === 0
                              ? 'shrink-0 font-mono'
                              : 'shrink-0 font-mono text-destructive'
                          }
                        >
                          {eb.capture_exit_code < 0
                            ? 'killed'
                            : `exit ${eb.capture_exit_code}`}
                        </span>
                      )}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {detail.oob_bindings && detail.oob_bindings.length > 0 && <CallbackEvidence bindings={detail.oob_bindings} />}

        <div className="mt-2 hidden border-t border-border pt-3 text-center text-xs text-muted-foreground md:block">
          <kbd className="font-sans">↑↓</kbd> navigate · <kbd className="font-sans">Esc</kbd> close
        </div>
    </>
  )
}
