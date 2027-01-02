import { ChevronFirst, ChevronLast, ChevronLeft, ChevronRight, Clipboard, Network, Scissors, SearchX, X } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { toast } from 'sonner'
import { freshRow, useFreshIds } from '../../hooks/useFreshIds'
import { useParamSync } from '../../hooks/useParamSync'
import { type StreamDirection, useTCPStream, useTCPStreamData, useTCPStreams } from '../../hooks/useTraffic'
import { hexColumns, hexDump, textDump } from '../../lib/bytes'
import { copyText } from '../../lib/clipboard'
import { selectedRow } from '../../lib/status'
import type { TCPStreamDetail, TCPStreamPage } from '../../lib/types'
import { cn, formatBytes, formatHostPort } from '../../lib/utils'
import { EmptyState, ErrorNotice } from '../DataStates'
import { PageHeader } from '../layout/PageHeader'
import { ScrollTable } from '../ScrollTable'
import { TableSkeleton } from '../skeletons/TableSkeleton'
import { TimeAgo } from '../TimeAgo'
import { Badge } from '../ui/badge'
import { Button } from '../ui/button'
import { Input } from '../ui/input'
import { Select } from '../ui/select'
import { Skeleton } from '../ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../ui/table'
import { type DetailHeight, DetailPanel, DetailSkeleton, Pager, Segmented, TagLabel, TrafficViewToggle, useDebounced, useRowKeys } from './shared'

const PAGE_SIZE = 50

// One chunk is fetched and rendered at a time, so a stream of megabytes opens
// as fast as a short one.
const CHUNK = 32 * 1024

type Mode = 'text' | 'hex'

export function TcpStreams(detailHeight: DetailHeight) {
  const [searchParams] = useSearchParams()
  const [host, setHost] = useState(searchParams.get('host') ?? '')
  const [port, setPort] = useState(searchParams.get('port') ?? '')
  const [identity, setIdentity] = useState(searchParams.get('identity') ?? '')
  const [tag, setTag] = useState(searchParams.get('tag') ?? '')
  const [page, setPage] = useState(0)
  const [selectedId, setSelectedId] = useState<string | null>(searchParams.get('selected'))
  const [mode, setMode] = useState<Mode>('text')

  const filters = {
    host: useDebounced(host),
    port: useDebounced(port),
    identity: useDebounced(identity),
    tag,
  }

  useParamSync({ view: 'tcp', host, port, identity, tag, selected: selectedId ?? '' })

  useEffect(() => {
    setPage(0)
  }, [filters.host, filters.port, filters.identity, tag])

  const { data, error, refetch } = useTCPStreams({ ...filters, page, size: PAGE_SIZE })
  const detail = useTCPStream(selectedId)

  // Keep the last page on screen while the next filter or page loads.
  const [lastPage, setLastPage] = useState<TCPStreamPage>()
  if (data && data !== lastPage) setLastPage(data)
  const shown = data ?? lastPage
  const rows = useMemo(() => shown?.rows ?? [], [shown])
  const total = shown?.total ?? 0
  useRowKeys(rows, selectedId, setSelectedId)

  // Later pages shift as streams close, so rows new to them are not new streams.
  const fresh = useFreshIds(useMemo(() => (page === 0 ? data?.rows.map(r => r.id) : undefined), [data, page]), JSON.stringify(filters))

  const hasFilters = host || port || identity || tag
  const clearFilters = () => {
    setHost('')
    setPort('')
    setIdentity('')
    setTag('')
  }

  return (
    <div className="flex h-full flex-col">
      <div className="space-y-3 border-b border-border p-3 md:px-6 md:pt-6 md:pb-3">
        <PageHeader
          title="Traffic"
          status={
            total > 0 && (
              <span className="text-xs tabular-nums text-muted-foreground">{`${page * PAGE_SIZE + 1}-${Math.min((page + 1) * PAGE_SIZE, total)} of ${total}`}</span>
            )
          }
          actions={
            hasFilters && (
              <Button variant="ghost" size="sm" onClick={clearFilters}>
                <X /> Clear filters
              </Button>
            )
          }
        />
        <div className="flex flex-wrap items-center gap-2">
          <TrafficViewToggle view="tcp" />
          <div className="grid w-full grid-cols-2 gap-2 sm:flex sm:w-auto sm:flex-wrap sm:items-center">
            <Input placeholder="Host" aria-label="Host" value={host} onChange={e => setHost(e.target.value)} className="sm:w-40" />
            <Input placeholder="Port" aria-label="Port" value={port} onChange={e => setPort(e.target.value)} className="sm:w-20" type="number" />
            <Select value={tag} onChange={e => setTag(e.target.value)} className="w-full sm:w-28" aria-label="Tag">
              <option value="">Tag</option>
              <option value="valid">Valid</option>
              <option value="invalid">Invalid</option>
              <option value="untagged">Untagged</option>
            </Select>
            <Input
              placeholder="Agent"
              aria-label="Attributed agent"
              value={identity}
              onChange={e => setIdentity(e.target.value)}
              className="sm:w-28"
              title="Agent named by the proxy tag (claimed by the client)"
            />
          </div>
        </div>
      </div>

      {error && (
        <ErrorNotice what="TCP streams" error={error} stale={!!shown} onRetry={() => refetch()} className="m-3 md:mx-6" />
      )}

      {!shown ? (
        !error && <div className="min-h-0 flex-1 overflow-hidden p-3 md:px-6"><TableSkeleton label="Loading TCP streams" columns={6} rows={12} /></div>
      ) : rows.length === 0 ? (
        <div className="flex min-h-0 flex-1 overflow-auto">
          {hasFilters ? (
            <EmptyState
              icon={SearchX}
              title="No TCP streams match these filters"
              action={
                <Button variant="outline" size="sm" onClick={clearFilters}>
                  Clear filters
                </Button>
              }
            />
          ) : (
            <EmptyState
              icon={Network}
              title="No TCP streams recorded yet"
              description="Streams sent through the SOCKS5 listener (serve --socks5) appear here once their connection closes."
            />
          )}
        </div>
      ) : (
        <ScrollTable
          stickyHeader
          className={cn('min-h-0 flex-1 rounded-none border-0 transition-opacity duration-150', !data && 'opacity-60')}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="hidden w-20 md:table-cell md:pl-6">Started</TableHead>
                <TableHead className="w-full max-md:pl-3">Host</TableHead>
                <TableHead className="hidden md:table-cell">Port</TableHead>
                <TableHead className="hidden md:table-cell">Tag</TableHead>
                <TableHead className="text-right">Sent</TableHead>
                <TableHead className="text-right max-md:pr-3">Received</TableHead>
                <TableHead className="hidden md:table-cell md:pr-6"><span className="sr-only">Truncated</span></TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map(row => (
                <TableRow
                  key={row.id}
                  data-row-id={row.id}
                  className={cn(
                    'cursor-pointer scroll-mt-10 leading-tight',
                    selectedId === row.id && [selectedRow, 'max-md:[&>td:nth-child(2)]:shadow-[inset_3px_0_0_var(--primary)]'],
                    fresh.has(row.id) && freshRow,
                  )}
                  onClick={() => setSelectedId(selectedId === row.id ? null : row.id)}
                >
                  <TableCell className="hidden text-xs text-muted-foreground md:table-cell md:pl-6">
                    <TimeAgo ts={row.started_at / 1000} />
                  </TableCell>
                  <TableCell className="max-w-0 font-mono text-xs max-md:pl-3" title={row.host}>
                    <button
                      type="button"
                      aria-expanded={selectedId === row.id}
                      className="block w-full truncate rounded text-left text-foreground -outline-offset-2"
                    >
                      {row.host}
                    </button>
                    <span className="mt-0.5 flex items-center gap-2 text-muted-foreground md:hidden">
                      <span>port {row.port}</span>
                      {row.truncated && <Scissors className="size-3 shrink-0 text-amber-700 dark:text-amber-400" role="img" aria-label="Not every byte was kept" />}
                      <TimeAgo ts={row.started_at / 1000} className="ml-auto shrink-0" />
                    </span>
                  </TableCell>
                  <TableCell className="hidden font-mono text-xs tabular-nums text-muted-foreground md:table-cell">{row.port}</TableCell>
                  <TableCell className="hidden max-w-[140px] truncate font-mono text-xs text-muted-foreground md:table-cell">
                    <TagLabel row={row} />
                  </TableCell>
                  <TableCell className="text-right font-mono text-xs whitespace-nowrap tabular-nums text-muted-foreground">
                    {formatBytes(row.c2s_bytes)}
                  </TableCell>
                  <TableCell className="text-right font-mono text-xs whitespace-nowrap tabular-nums text-muted-foreground max-md:pr-3">
                    {formatBytes(row.s2c_bytes)}
                  </TableCell>
                  <TableCell className="hidden md:table-cell md:pr-6">
                    {row.truncated && (
                      <Badge variant="medium" className="px-1.5 py-0 text-xs" title="Not every byte was kept">truncated</Badge>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </ScrollTable>
      )}

      <Pager page={page} totalPages={Math.ceil(total / PAGE_SIZE)} onPage={setPage} />

      {selectedId !== null && (
        <DetailPanel id={selectedId} label="Stream details" onClose={() => setSelectedId(null)} {...detailHeight}>
          {detail.data ? (
            <div key={detail.data.id} className="flex min-h-0 min-w-0 flex-1 flex-col">
              <div className="flex items-center gap-2 border-b border-border px-3 py-1 text-xs text-muted-foreground md:px-6">
                <div className="min-w-0 flex-1">
                  <span className="break-all font-mono text-foreground">{formatHostPort(detail.data.host, detail.data.port)}</span>
                  {' '}{new Date(detail.data.started_at).toLocaleString()}, open for {(detail.data.duration_ms / 1000).toFixed(1)} s
                  {detail.data.client_addr && <>, from <span className="font-mono">{detail.data.client_addr}</span></>}
                  {detail.data.tag_valid !== undefined && <>, tag <span className="font-mono"><TagLabel row={detail.data} /></span></>}
                </div>
                <Segmented
                  label="Show as"
                  value={mode}
                  options={[{ value: 'text', label: 'Text' }, { value: 'hex', label: 'Hex' }]}
                  onChange={setMode}
                />
              </div>
              <div className="flex min-h-0 flex-1 flex-col divide-border overflow-y-auto max-md:divide-y md:flex-row md:divide-x md:overflow-hidden">
                <StreamPanel stream={detail.data} direction="c2s" mode={mode} className="md:pl-3" />
                <StreamPanel stream={detail.data} direction="s2c" mode={mode} className="md:pr-3" />
              </div>
            </div>
          ) : detail.error ? (
            <ErrorNotice what="this stream" error={detail.error} onRetry={() => detail.refetch()} className="m-3 md:mx-6" />
          ) : (
            <DetailSkeleton label="Loading stream" />
          )}
        </DetailPanel>
      )}
    </div>
  )
}

function StreamPanel({ stream, direction, mode, className }: { stream: TCPStreamDetail; direction: StreamDirection; mode: Mode; className?: string }) {
  const label = direction === 'c2s' ? 'Client to server' : 'Server to client'
  const total = stream[`${direction}_bytes`]
  const kept = stream[`${direction}_kept`]
  const [offset, setOffset] = useState(0)
  const [columns, setColumns] = useState<8 | 16>(16)
  const contentRef = useRef<HTMLDivElement>(null)
  const { data, error, refetch } = useTCPStreamData(stream.id, direction, offset, CHUNK, kept > 0)

  useEffect(() => {
    const el = contentRef.current
    if (!el) return
    const ro = new ResizeObserver(entries => setColumns(hexColumns(entries[0].contentRect.width)))
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  useEffect(() => {
    contentRef.current?.scrollTo?.(0, 0)
  }, [offset])

  const shown = useMemo(
    () => (data ? (mode === 'hex' ? hexDump(data, offset, columns) : textDump(data)) : ''),
    [data, mode, offset, columns],
  )
  const last = Math.max(0, Math.ceil(kept / CHUNK) - 1) * CHUNK

  const copy = async () => {
    if (await copyText(shown)) toast.success('Copied to clipboard')
  }

  return (
    <section aria-label={label} className={cn('flex min-w-0 shrink-0 flex-col md:min-h-0 md:flex-1', className)}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-1 text-xs text-muted-foreground">
        <span className="font-medium">{label}</span>
        <span className="tabular-nums">{formatBytes(total)}</span>
        {kept < total && <span className="text-amber-700 dark:text-amber-400">first {formatBytes(kept)} recorded</span>}
        <div className="ml-auto flex items-center gap-2">
          {last > 0 && (
            <div className="flex items-center gap-0.5">
              <ChunkButton label="First" onClick={() => setOffset(0)} disabled={offset === 0} icon={ChevronFirst} />
              <ChunkButton label="Previous" onClick={() => setOffset(offset - CHUNK)} disabled={offset === 0} icon={ChevronLeft} />
              <span className="tabular-nums">{offset / CHUNK + 1} of {last / CHUNK + 1}</span>
              <ChunkButton label="Next" onClick={() => setOffset(offset + CHUNK)} disabled={offset >= last} icon={ChevronRight} />
              <ChunkButton label="Last" onClick={() => setOffset(last)} disabled={offset >= last} icon={ChevronLast} />
            </div>
          )}
          <Button variant="ghost" size="xs" onClick={copy} disabled={!shown} aria-label={`Copy ${label.toLowerCase()}`}>
            <Clipboard /> Copy
          </Button>
        </div>
      </div>
      <div ref={contentRef} className="max-h-96 min-h-0 flex-1 overflow-auto px-3 pb-3 md:max-h-none">
        {error ? (
          <ErrorNotice what="the bytes" error={error} onRetry={() => refetch()} />
        ) : kept === 0 ? (
          <p className="text-xs text-muted-foreground">Nothing recorded</p>
        ) : !data ? (
          <Skeleton className="h-3.5 w-3/4" />
        ) : (
          <pre className={cn('font-mono text-xs leading-relaxed', mode === 'hex' ? 'whitespace-pre' : 'whitespace-pre-wrap break-all')}>
            {shown}
          </pre>
        )}
      </div>
    </section>
  )
}

function ChunkButton({ label, icon: Icon, ...props }: { label: string; icon: typeof ChevronFirst; onClick: () => void; disabled: boolean }) {
  return (
    <Button variant="ghost" size="icon-xs" aria-label={label} title={label} {...props}>
      <Icon />
    </Button>
  )
}
