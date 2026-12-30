import { useState, useEffect, useCallback, useRef, useMemo, type ReactNode } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Download, GitBranch, List, SearchX, ShieldAlert, ChevronLeft, ChevronRight, Server } from 'lucide-react'
import { AssetGraph } from '../components/AssetGraph'
import { EmptyState, ErrorNotice } from '../components/DataStates'
import { PageHeader, useEmbeddedPage } from '../components/layout/PageHeader'
import { ScrollTable } from '../components/ScrollTable'
import { SearchField } from '../components/SearchField'
import { Badge, severityVariant } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/table'
import { Sheet, SheetContent, SheetHeader, SheetTitle, SheetDescription } from '../components/ui/sheet'

import { Skeleton } from '../components/ui/skeleton'
import { GraphSkeleton } from '../components/skeletons/GraphSkeleton'
import { TableSkeleton } from '../components/skeletons/TableSkeleton'
import { freshRow, useFreshIds } from '../hooks/useFreshIds'
import { useParamSync } from '../hooks/useParamSync'
import { exportAssetCSV } from '../lib/export'
import { formatLocation } from '../lib/format'
import { Link, useSearchParams } from 'react-router-dom'
import { toast } from 'sonner'
import { cn } from '../lib/utils'
import { fetchAsset, fetchAssets, getAssetFindings, type Asset } from '../lib/api'
import { jsonText } from '../lib/json-text'

type ViewMode = 'table' | 'graph'

const ASSET_TYPES = [
  { key: '', label: 'All' },
  { key: 'root_domain', label: 'Domains' },
  { key: 'ip', label: 'IPs' },
  { key: 'subdomain', label: 'Subdomains' },
  { key: 'service', label: 'Services' },
  { key: 'endpoint', label: 'Endpoints' },
  { key: 'app', label: 'Apps' },
] as const

const TYPE_COLORS: Record<string, string> = {
  root_domain: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/25',
  subdomain: 'bg-cyan-500/15 text-cyan-700 dark:text-cyan-400 border-cyan-500/25',
  ip: 'bg-violet-500/15 text-violet-700 dark:text-violet-400 border-violet-500/25',
  service: 'bg-blue-500/15 text-blue-700 dark:text-blue-400 border-blue-500/25',
  endpoint: 'bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-500/25',
  app: 'bg-rose-500/15 text-rose-700 dark:text-rose-400 border-rose-500/25',
  company: 'bg-slate-500/15 text-muted-foreground border-slate-500/25',
}

const TYPE_BAR_COLORS: Record<string, string> = {
  root_domain: 'bg-emerald-500',
  subdomain: 'bg-cyan-500',
  ip: 'bg-violet-500',
  service: 'bg-blue-500',
  endpoint: 'bg-amber-500',
  app: 'bg-rose-500',
  company: 'bg-slate-500',
}

function AssetTypeBar({ assets }: { assets: Asset[] }) {
  const counts = useMemo(() => {
    const c: Record<string, number> = {}
    for (const a of assets) {
      c[a.type] = (c[a.type] ?? 0) + 1
    }
    return c
  }, [assets])

  const total = assets.length
  if (total === 0) return null

  const segments = Object.entries(counts)
    .sort(([, a], [, b]) => b - a)
    .map(([type, count]) => ({
      type,
      count,
      color: TYPE_BAR_COLORS[type] ?? 'bg-slate-400',
    }))

  return (
    <div className="space-y-1.5">
      <div aria-hidden="true" className="flex h-1.5 gap-px overflow-hidden rounded-full bg-muted">
        {segments.map(s => (
          <div key={s.type} className={s.color} style={{ flexGrow: s.count }} />
        ))}
      </div>
      <ul className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
        {segments.map(s => (
          <li key={s.type} className="flex items-center gap-1.5">
            <span aria-hidden="true" className={cn('size-2 rounded-full', s.color)} />
            <span className="tabular-nums">{s.count} {s.type.replace(/_/g, ' ')}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

const PAGE_SIZE = 50

function useDebounce<T>(value: T, ms: number): T {
  const [debounced, setDebounced] = useState(value)
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(value), ms)
    return () => clearTimeout(timer)
  }, [value, ms])
  return debounced
}

function TypeBadge({ type }: { type: string }) {
  return (
    <span
      className={cn(
        'inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium border',
        TYPE_COLORS[type] ?? TYPE_COLORS.company,
      )}
    >
      {type}
    </span>
  )
}

function MethodBadge({ method }: { method: string }) {
  const colors: Record<string, string> = {
    GET: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400',
    POST: 'bg-blue-500/15 text-blue-700 dark:text-blue-400',
    PUT: 'bg-amber-500/15 text-amber-700 dark:text-amber-400',
    DELETE: 'bg-rose-500/15 text-rose-700 dark:text-rose-400',
    PATCH: 'bg-violet-500/15 text-violet-700 dark:text-violet-400',
    OPTIONS: 'bg-slate-500/15 text-muted-foreground',
    HEAD: 'bg-slate-500/15 text-muted-foreground',
  }
  return (
    <span
      className={cn(
        'inline-flex items-center rounded px-1.5 py-0.5 text-xs font-mono font-medium',
        colors[method] ?? colors.GET,
      )}
    >
      {method}
    </span>
  )
}

function dataStr(val: unknown): string {
  if (val == null) return ''
  if (typeof val === 'string') return val
  if (typeof val === 'number' || typeof val === 'boolean') return String(val)
  if (Array.isArray(val)) return val.map(dataStr).join(', ')
  return JSON.stringify(val)
}

function AllColumns({ asset }: { asset: Asset }) {
  return (
    <>
      <TableCell><TypeBadge type={asset.type} /></TableCell>
      <TableCell className="max-w-0 w-full min-w-40 text-foreground" title={asset.label}><OpenAsset>{asset.label}</OpenAsset></TableCell>
      <TableCell className="text-muted-foreground font-mono tabular-nums">{asset.id}</TableCell>
    </>
  )
}

function DomainColumns({ asset }: { asset: Asset }) {
  return (
    <>
      <TableCell className="text-foreground"><OpenAsset>{asset.label}</OpenAsset></TableCell>
      <TableCell className="text-muted-foreground">{dataStr(asset.data.record_type)}</TableCell>
      <TableCell className="text-muted-foreground truncate max-w-xs" title={dataStr(asset.data.record_value)}>{dataStr(asset.data.record_value)}</TableCell>
    </>
  )
}

function IPColumns({ asset }: { asset: Asset }) {
  return (
    <>
      <TableCell className="text-foreground font-mono"><OpenAsset>{asset.label}</OpenAsset></TableCell>
      <TableCell className="text-muted-foreground truncate max-w-xs" title={dataStr(asset.data.bound_domains)}>{dataStr(asset.data.bound_domains)}</TableCell>
      <TableCell className="text-muted-foreground tabular-nums">{dataStr(asset.data.open_ports)}</TableCell>
    </>
  )
}

function SubdomainColumns({ asset }: { asset: Asset }) {
  return (
    <>
      <TableCell className="text-foreground"><OpenAsset>{asset.label}</OpenAsset></TableCell>
      <TableCell className="text-muted-foreground">{dataStr(asset.data.root_domain)}</TableCell>
      <TableCell className="text-muted-foreground">{dataStr(asset.data.record_type)}</TableCell>
      <TableCell className="text-muted-foreground truncate max-w-xs" title={dataStr(asset.data.record_value)}>{dataStr(asset.data.record_value)}</TableCell>
    </>
  )
}

function ServiceColumns({ asset }: { asset: Asset }) {
  return (
    <>
      <TableCell className="text-foreground truncate max-w-xs" title={asset.label}><OpenAsset>{asset.label}</OpenAsset></TableCell>
      <TableCell className="text-muted-foreground tabular-nums">{dataStr(asset.data.status_code)}</TableCell>
      <TableCell className="text-muted-foreground truncate max-w-[200px]" title={dataStr(asset.data.technologies)}>{dataStr(asset.data.technologies)}</TableCell>
      <TableCell className="text-muted-foreground truncate max-w-xs" title={dataStr(asset.data.page_title)}>{dataStr(asset.data.page_title)}</TableCell>
    </>
  )
}

function EndpointColumns({ asset }: { asset: Asset }) {
  const method = typeof asset.data.method === 'string' ? asset.data.method : 'GET'
  const params = Array.isArray(asset.data.params) ? asset.data.params.length : 0
  return (
    <>
      <TableCell><MethodBadge method={method} /></TableCell>
      <TableCell className="text-foreground truncate max-w-md font-mono" title={asset.label}><OpenAsset>{asset.label}</OpenAsset></TableCell>
      <TableCell className="text-muted-foreground">{params}</TableCell>
    </>
  )
}

function AppColumns({ asset }: { asset: Asset }) {
  return (
    <>
      <TableCell className="text-foreground"><OpenAsset>{asset.label}</OpenAsset></TableCell>
      <TableCell className="text-muted-foreground font-mono">{dataStr(asset.data.bundle_id)}</TableCell>
      <TableCell className="text-muted-foreground">{dataStr(asset.data.category)}</TableCell>
    </>
  )
}

const COLUMN_HEADERS: Record<string, string[]> = {
  '': ['Type', 'Label', 'ID'],
  root_domain: ['Domain', 'Record Type', 'Record Value'],
  ip: ['IP Address', 'Bound Domains', 'Open Ports'],
  subdomain: ['Subdomain', 'Root Domain', 'Record Type', 'Record Value'],
  service: ['URL', 'Status Code', 'Technologies', 'Page Title'],
  endpoint: ['Method', 'URL', 'Params'],
  app: ['Name', 'Bundle ID', 'Category'],
}

function AssetRow({ asset, typeFilter, fresh, onClick }: { asset: Asset; typeFilter: string; fresh: boolean; onClick: () => void }) {
  const key = typeFilter || ''
  return (
    <TableRow onClick={onClick} className={cn('cursor-pointer [&>td:first-child]:pl-3', fresh && freshRow)}>
      {key === '' && <AllColumns asset={asset} />}
      {key === 'root_domain' && <DomainColumns asset={asset} />}
      {key === 'ip' && <IPColumns asset={asset} />}
      {key === 'subdomain' && <SubdomainColumns asset={asset} />}
      {key === 'service' && <ServiceColumns asset={asset} />}
      {key === 'endpoint' && <EndpointColumns asset={asset} />}
      {key === 'app' && <AppColumns asset={asset} />}
      {key === 'company' && <AllColumns asset={asset} />}
    </TableRow>
  )
}

function OpenAsset({ children }: { children: ReactNode }) {
  return (
    <button type="button" className="block w-full truncate rounded text-left -outline-offset-2">
      {children}
    </button>
  )
}

function DetailPanel({ asset, onClose }: { asset: Asset; onClose: () => void }) {
  const { data: findings, isLoading: findingsLoading, error: findingsError, refetch: refetchFindings } = useQuery({
    queryKey: ['asset-findings', asset.id],
    queryFn: () => getAssetFindings(asset.id),
  })

  return (
    <Sheet open onOpenChange={(open) => { if (!open) onClose() }}>
      <SheetContent className="w-full max-w-md overflow-y-auto sm:max-w-md">
        <SheetHeader className="border-b border-border">
          <SheetTitle className="flex items-center gap-2">
            <TypeBadge type={asset.type} />
            <span className="text-sm text-muted-foreground font-mono">#{asset.id}</span>
          </SheetTitle>
          <SheetDescription className="sr-only">Asset details</SheetDescription>
        </SheetHeader>
        <div className="p-4">
          <h2 className="text-lg font-medium text-foreground mb-4 break-all">{asset.label}</h2>
          <div className="space-y-2">
            {Object.entries(asset.data).map(([key, val]) => (
              <div key={key} className="flex flex-col gap-0.5">
                <span className="text-xs text-muted-foreground first-letter:uppercase">{key.replace(/_/g, ' ')}</span>
                <span className="text-sm text-foreground break-all">
                  {typeof val === 'object' && val !== null ? (
                    <pre className="text-xs bg-muted rounded p-2 overflow-x-auto whitespace-pre-wrap">
                      {jsonText(val)}
                    </pre>
                  ) : (
                    dataStr(val)
                  )}
                </span>
              </div>
            ))}
            {Object.keys(asset.data).length === 0 && (
              <p className="text-sm text-muted-foreground">No additional data</p>
            )}
          </div>

          <div className="mt-6 border-t border-border pt-4">
            <h3 className="text-sm font-medium text-foreground flex items-center gap-1.5 mb-3">
              <ShieldAlert className="w-4 h-4 text-muted-foreground" />
              Linked findings
            </h3>
            {findingsLoading ? (
              <div role="status" aria-label="Loading linked findings" className="space-y-2">
                <Skeleton className="h-16" />
                <Skeleton className="h-16" />
              </div>
            ) : findingsError ? (
              <ErrorNotice what="linked findings" error={findingsError} onRetry={() => refetchFindings()} />
            ) : !findings || findings.length === 0 ? (
              <p className="text-sm text-muted-foreground">No linked findings</p>
            ) : (
              <div className="space-y-2">
                {findings.map((f) => (
                  <Link
                    key={f.id}
                    to={`/findings?id=${f.id}`}
                    className="block rounded-md border border-border p-3 hover:bg-accent transition-colors"
                  >
                    <div className="flex items-center gap-2 mb-1">
                      <Badge variant={severityVariant(f.severity)}>{f.severity}</Badge>
                      <span className="text-sm font-medium text-foreground truncate">{f.vulnclass}</span>
                    </div>
                    {f.location && (
                      <p className="mb-1 truncate font-mono text-xs text-muted-foreground" title={formatLocation(f.location)}>{formatLocation(f.location)}</p>
                    )}
                    <p className="text-xs text-muted-foreground line-clamp-2">{f.summary}</p>
                  </Link>
                ))}
              </div>
            )}
          </div>
        </div>
      </SheetContent>
    </Sheet>
  )
}

export default function Assets() {
  const embedded = useEmbeddedPage()
  const [searchParams] = useSearchParams()
  const [typeFilter, setTypeFilter] = useState(searchParams.get('type') ?? '')
  const [dslInput, setDslInput] = useState('')
  const [page, setPage] = useState(0)
  const [selectedAsset, setSelectedAsset] = useState<Asset | null>(null)
  const [viewMode, setViewMode] = useState<ViewMode>('table')
  const pendingAssetId = useRef<number | null>(
    searchParams.get('id') ? Number(searchParams.get('id')) : null
  )

  const debouncedDsl = useDebounce(dslInput, 300)

  useEffect(() => {
    setPage(0)
  }, [typeFilter, debouncedDsl])

  const selectedId = selectedAsset?.id ?? null

  useParamSync({ type: typeFilter, id: selectedId === null ? '' : String(selectedId) })

  const { data, isLoading, isPlaceholderData, error, refetch } = useQuery({
    queryKey: ['assets', typeFilter, debouncedDsl, page],
    queryFn: () =>
      fetchAssets({
        type: typeFilter || undefined,
        dsl: debouncedDsl || undefined,
        limit: PAGE_SIZE,
        offset: page * PAGE_SIZE,
      }),
    // Each type has its own columns, so rows of another type cannot stand in.
    placeholderData: (previous, query) => (query?.queryKey[1] === typeFilter ? keepPreviousData(previous) : undefined),
  })

  const { data: allData } = useQuery({
    queryKey: ['assets-distribution'],
    queryFn: () => fetchAssets({ limit: 1000, offset: 0 }),
  })

  const { data: graphData, isLoading: graphLoading } = useQuery({
    queryKey: ['assets-graph', typeFilter, debouncedDsl],
    queryFn: () =>
      fetchAssets({
        type: typeFilter || undefined,
        dsl: debouncedDsl || undefined,
        limit: 500,
        offset: 0,
      }),
    enabled: viewMode === 'graph',
  })

  const total = data?.total ?? 0
  const assets = data?.assets ?? []
  const start = page * PAGE_SIZE + 1
  const end = Math.min((page + 1) * PAGE_SIZE, total)
  const headers = COLUMN_HEADERS[typeFilter] ?? COLUMN_HEADERS['']

  const fresh = useFreshIds(
    useMemo(() => (isPlaceholderData || page > 0 ? undefined : data?.assets.map(a => a.id)), [data, isPlaceholderData, page]),
    JSON.stringify([typeFilter, debouncedDsl]),
  )
  const hasFilters = dslInput !== '' || typeFilter !== ''
  const clearFilters = () => {
    setDslInput('')
    setTypeFilter('')
  }

  useEffect(() => {
    const id = pendingAssetId.current
    if (!id) return
    pendingAssetId.current = null
    fetchAsset(id).then(setSelectedAsset, () => toast.error(`Asset #${id} could not be loaded`))
  }, [])

  const handleClose = useCallback(() => setSelectedAsset(null), [])

  return (
    <div className="flex h-full flex-col">
      <div className={cn('space-y-3', embedded ? 'pb-4' : 'p-3 md:px-6 md:pt-6 md:pb-4')}>
        <PageHeader
          title="Assets"
          count={allData?.total}
          actions={
            <>
              <div role="group" aria-label="View" className="flex rounded-lg border border-border p-0.5">
                {([['table', List, 'Table'], ['graph', GitBranch, 'Graph']] as const).map(([mode, Icon, label]) => (
                  <Button
                    key={mode}
                    variant={viewMode === mode ? 'secondary' : 'ghost'}
                    size="icon-xs"
                    aria-label={label}
                    title={label}
                    aria-pressed={viewMode === mode}
                    onClick={() => setViewMode(mode)}
                    className={cn(viewMode !== mode && 'text-muted-foreground')}
                  >
                    <Icon />
                  </Button>
                ))}
              </div>
              <Button
                variant="outline"
                size="sm"
                onClick={() => { exportAssetCSV(assets, 'assets.csv'); toast.success('Assets exported as CSV') }}
                disabled={assets.length === 0}
              >
                <Download /> Export
              </Button>
            </>
          }
        />
        {allData ? <AssetTypeBar assets={allData.assets} /> : isLoading && <Skeleton className="h-7" />}
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <div role="group" aria-label="Asset type" className="flex flex-wrap gap-1">
            {ASSET_TYPES.map((t) => (
              <Button
                key={t.key}
                variant={typeFilter === t.key ? 'secondary' : 'ghost'}
                size="sm"
                aria-pressed={typeFilter === t.key}
                onClick={() => setTypeFilter(t.key)}
                className={cn(typeFilter === t.key ? 'ring-1 ring-foreground/40' : 'text-muted-foreground')}
              >
                {t.label}
              </Button>
            ))}
          </div>
          <SearchField
            value={dslInput}
            onChange={setDslInput}
            placeholder="domain=example.com AND type=service"
            label="Search assets"
            className="sm:min-w-64 sm:flex-1"
            inputClassName="font-mono"
          />
        </div>
      </div>

      {error && (
        <ErrorNotice what="assets" error={error} stale={!!data} onRetry={() => refetch()} className={cn('mb-3', !embedded && 'mx-3 md:mx-6')} />
      )}

      {isLoading ? (
        <div className={cn(!embedded && 'px-3 md:px-6')}><TableSkeleton label="Loading assets" columns={3} rows={12} /></div>
      ) : !data ? null : viewMode === 'graph' ? (
        <div className="min-h-96 flex-1 overflow-auto border-t border-border">
          {graphLoading ? (
            <GraphSkeleton />
          ) : (
            <AssetGraph assets={graphData?.assets ?? []} onSelectAsset={setSelectedAsset} />
          )}
        </div>
      ) : assets.length === 0 ? (
        hasFilters ? (
          <EmptyState
            icon={SearchX}
            title="No assets match these filters"
            description="Search takes field=value terms joined with AND, or plain text."
            action={
              <Button variant="outline" size="sm" onClick={clearFilters}>
                Clear filters
              </Button>
            }
          />
        ) : (
          <EmptyState
            icon={Server}
            title="No assets yet"
            description="Hosts, services and endpoints appear here as agents discover them."
          />
        )
      ) : (
        <ScrollTable
          stickyHeader
          className={cn('min-h-0 flex-1 transition-opacity duration-150', !embedded && 'mx-3 md:mx-6', total <= PAGE_SIZE && 'flex-initial', isPlaceholderData && 'opacity-60')}
        >
          <Table>
            <TableHeader>
              <TableRow>
                {headers.map((h) => (
                  <TableHead key={h} className="first:pl-3">{h}</TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {assets.map((asset) => (
                <AssetRow
                  key={asset.id}
                  asset={asset}
                  typeFilter={typeFilter}
                  fresh={fresh.has(asset.id)}
                  onClick={() => setSelectedAsset(asset)}
                />
              ))}
            </TableBody>
          </Table>
        </ScrollTable>
      )}

      {data && total > 0 && viewMode === 'table' && (
        <div className={cn('flex shrink-0 items-center justify-between py-2 text-xs text-muted-foreground', !embedded && 'px-3 md:px-6')}>
          <span className="tabular-nums">
            {start}-{end} of {total}
          </span>
          {total > PAGE_SIZE && (
            <div className="flex items-center gap-1">
              <Button variant="ghost" size="icon-sm" aria-label="Previous page" onClick={() => setPage((p) => Math.max(0, p - 1))} disabled={page === 0}>
                <ChevronLeft />
              </Button>
              <Button variant="ghost" size="icon-sm" aria-label="Next page" onClick={() => setPage((p) => p + 1)} disabled={end >= total}>
                <ChevronRight />
              </Button>
            </div>
          )}
        </div>
      )}

      {selectedAsset && <DetailPanel asset={selectedAsset} onClose={handleClose} />}
    </div>
  )
}
