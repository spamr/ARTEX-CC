import { Clipboard, Download, Globe, SearchX, SlidersHorizontal, Terminal, X } from 'lucide-react'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { EmptyState, ErrorNotice } from '../components/DataStates'
import { PageHeader } from '../components/layout/PageHeader'
import { ScrollTable } from '../components/ScrollTable'
import { SearchField } from '../components/SearchField'
import { SortHead } from '../components/SortHead'
import { TimeAgo } from '../components/TimeAgo'
import { Badge, type BadgeVariant } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Input } from '../components/ui/input'
import { Select } from '../components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/table'

import { TableSkeleton } from '../components/skeletons/TableSkeleton'
import { type DetailHeight, DetailPanel, DetailSkeleton, Pager, TagLabel, TrafficViewToggle, useDebounced, useRowKeys } from '../components/traffic/shared'
import { TcpStreams } from '../components/traffic/TcpStreams'
import { freshRow, useFreshIds } from '../hooks/useFreshIds'
import { useParamSync } from '../hooks/useParamSync'
import { type TrafficFilters, useTraffic, useTrafficDetail } from '../hooks/useTraffic'
import { toast } from 'sonner'
import { copyText } from '../lib/clipboard'
import { buildCurl } from '../lib/curl'
import { exportTrafficCSV } from '../lib/export'
import { indentedJson } from '../lib/json-text'
import { selectedRow } from '../lib/status'
import type { TrafficExchange, TrafficPage } from '../lib/types'
import { cn, formatBytes } from '../lib/utils'

const PAGE_SIZE = 50

const METHOD_VARIANT: Record<string, BadgeVariant> = {
  GET: 'get',
  POST: 'post',
  PUT: 'put',
  DELETE: 'delete',
  PATCH: 'patch',
}

function statusColor(code: number): string {
  if (code >= 200 && code < 300) return 'text-emerald-700 dark:text-emerald-400'
  if (code >= 300 && code < 400) return 'text-blue-700 dark:text-blue-400'
  if (code >= 400 && code < 500) return 'text-amber-700 dark:text-amber-400'
  if (code >= 500) return 'text-rose-700 dark:text-rose-400'
  return 'text-muted-foreground'
}

export default function Traffic() {
  const [searchParams] = useSearchParams()
  const [height, setHeight] = useState(360)
  const View = searchParams.get('view') === 'tcp' || searchParams.get('selected')?.startsWith('tcp-') ? TcpStreams : Exchanges
  return <View height={height} setHeight={setHeight} />
}

function Exchanges(detailHeight: DetailHeight) {
  const [searchParams] = useSearchParams()
  const [host, setHost] = useState(searchParams.get('host') ?? '')
  const [method, setMethod] = useState(searchParams.get('method') ?? '')
  const [statusInput, setStatusInput] = useState(searchParams.get('status') ?? '')
  const [query, setQuery] = useState('')
  const [bodySearch, setBodySearch] = useState(false)
  const [respMin, setRespMin] = useState('')
  const [respMax, setRespMax] = useState('')
  const [since, setSince] = useState('')
  const [until, setUntil] = useState('')
  const [identity, setIdentity] = useState(searchParams.get('identity') ?? '')
  const [tag, setTag] = useState(searchParams.get('tag') ?? '')
  const [showFilters, setShowFilters] = useState(false)
  const [sortCol, setSortCol] = useState('')
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc' | ''>('')
  const debouncedQuery = useDebounced(query)
  const debouncedHost = useDebounced(host)
  const debouncedStatus = useDebounced(statusInput)
  const debouncedRespMin = useDebounced(respMin)
  const debouncedRespMax = useDebounced(respMax)
  const debouncedSince = useDebounced(since)
  const debouncedUntil = useDebounced(until)
  const debouncedIdentity = useDebounced(identity)
  const statusUnfinished = /^[1-5][\dx]?$/i.test(debouncedStatus.trim())
  const bodyTooShort = bodySearch && debouncedQuery !== '' && [...debouncedQuery.trim()].length < 3
  const [page, setPage] = useState(0)
  const [selectedId, setSelectedId] = useState<string | null>(
    searchParams.get('selected'),
  )
  const [pane, setPane] = useState<'request' | 'response'>('request')

  useParamSync({ host, method, status: statusInput, identity, tag, selected: selectedId ?? '' })

  useEffect(() => {
    setPage(0)
  }, [debouncedHost, method, debouncedStatus, debouncedQuery, debouncedRespMin, debouncedRespMax, debouncedSince, debouncedUntil, debouncedIdentity, tag, bodySearch])

  const filters: TrafficFilters = useMemo(
    () => ({
      host: debouncedHost,
      method,
      status: statusUnfinished ? '' : debouncedStatus,
      query: bodySearch ? '' : debouncedQuery,
      body: bodySearch && !bodyTooShort ? debouncedQuery : '',
      respMin: debouncedRespMin,
      respMax: debouncedRespMax,
      since: debouncedSince,
      until: debouncedUntil,
      identity: debouncedIdentity,
      tag,
      sort: sortCol,
      order: sortOrder,
      page,
      size: PAGE_SIZE,
    }),
    [debouncedHost, method, debouncedStatus, statusUnfinished, debouncedQuery, bodySearch, bodyTooShort, debouncedRespMin, debouncedRespMax, debouncedSince, debouncedUntil, debouncedIdentity, tag, sortCol, sortOrder, page],
  )

  const { data, error, refetch } = useTraffic(filters)
  const detail = useTrafficDetail(selectedId)

  // Keep the last page on screen while the next filter or page loads.
  const [lastPage, setLastPage] = useState<TrafficPage>()
  if (data && data !== lastPage) setLastPage(data)
  const shown = data ?? lastPage
  const rows = useMemo(() => shown?.rows ?? [], [shown])
  const total = shown?.total ?? 0
  const totalPages = Math.ceil(total / PAGE_SIZE)
  const rangeStart = page * PAGE_SIZE + 1
  const rangeEnd = Math.min((page + 1) * PAGE_SIZE, total)

  // Later pages shift as traffic arrives, so rows new to them are not new traffic.
  const fresh = useFreshIds(useMemo(() => (page === 0 ? data?.rows.map(r => r.id) : undefined), [data, page]), JSON.stringify(filters))

  useRowKeys(rows, selectedId, setSelectedId)

  const toggleSort = useCallback((col: string) => {
    if (sortCol === col) {
      if (sortOrder === 'desc') setSortOrder('asc')
      else { setSortCol(''); setSortOrder('') }
    } else {
      setSortCol(col)
      setSortOrder('desc')
    }
  }, [sortCol, sortOrder])
  const sortDir = (col: string) => (sortCol === col ? sortOrder || null : null)

  const clearFilters = useCallback(() => {
    setHost('')
    setMethod('')
    setStatusInput('')
    setQuery('')
    setBodySearch(false)
    setRespMin('')
    setRespMax('')
    setSince('')
    setUntil('')
    setIdentity('')
    setTag('')
  }, [])

  const fieldFilters = [host, method, statusInput, respMin, respMax, since, until, identity, tag].filter(Boolean).length
  const hasFilters = fieldFilters > 0 || query !== ''

  return (
    <div className="flex h-full flex-col">
      <div className="space-y-3 border-b border-border p-3 md:px-6 md:pt-6 md:pb-3">
        <PageHeader
          title="Traffic"
          status={
            total > 0 && (
              <span className="text-xs tabular-nums text-muted-foreground">{`${rangeStart}-${rangeEnd} of ${total}`}</span>
            )
          }
          actions={
            <>
              {hasFilters && (
                <Button variant="ghost" size="sm" onClick={clearFilters}>
                  <X /> Clear filters
                </Button>
              )}
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  exportTrafficCSV(rows, 'traffic.csv')
                  toast.success('Exported traffic as CSV')
                }}
                disabled={rows.length === 0}
              >
                <Download /> Export CSV
              </Button>
            </>
          }
        />

        <div className="flex flex-wrap items-center gap-2">
          <TrafficViewToggle view="http" />
          <div className="flex min-w-0 flex-1 basis-48 items-center sm:basis-60 gap-1 sm:max-w-sm">
            <SearchField
              value={query}
              onChange={setQuery}
              placeholder={bodySearch ? 'Search bodies...' : 'Search...'}
              label={bodySearch ? 'Search request and response bodies' : 'Search traffic'}
            />
            <Button
              variant={bodySearch ? 'secondary' : 'ghost'}
              aria-pressed={bodySearch}
              onClick={() => setBodySearch(b => !b)}
              title={bodySearch ? 'Searching request and response bodies' : 'Search request and response bodies'}
              className={cn(bodySearch ? 'ring-1 ring-foreground/40' : 'text-muted-foreground')}
            >
              Body
            </Button>
          </div>
          <Button variant="outline" aria-expanded={showFilters} onClick={() => setShowFilters(v => !v)} className="lg:hidden">
            <SlidersHorizontal /> Filters
            {fieldFilters > 0 && <span className="tabular-nums text-muted-foreground">{fieldFilters}</span>}
          </Button>
          <div className={cn('grid w-full grid-cols-2 gap-2 sm:flex sm:flex-wrap sm:items-center lg:flex lg:w-auto', !showFilters && 'hidden sm:hidden')}>
            <Input
              placeholder="Host"
              aria-label="Host"
              value={host}
              onChange={e => setHost(e.target.value)}
              className="sm:w-40"
            />
            <Input
              placeholder="Status (200, 4xx)"
              aria-label="Status codes"
              value={statusInput}
              onChange={e => setStatusInput(e.target.value)}
              className="sm:w-36"
            />
            <Select value={method} onChange={e => setMethod(e.target.value)} className="w-full sm:w-28" aria-label="Method">
              <option value="">Method</option>
              {['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'].map(m => (
                <option key={m} value={m}>{m}</option>
              ))}
            </Select>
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
            <div className="flex items-center gap-1">
              <Input
                placeholder="Min"
                aria-label="Minimum response size in bytes"
                title="Minimum response size in bytes"
                value={respMin}
                onChange={e => setRespMin(e.target.value)}
                className="max-sm:px-2 sm:w-18"
                type="number"
              />
              <span aria-hidden="true" className="text-muted-foreground">-</span>
              <Input
                placeholder="Max"
                aria-label="Maximum response size in bytes"
                title="Maximum response size in bytes"
                value={respMax}
                onChange={e => setRespMax(e.target.value)}
                className="max-sm:px-2 sm:w-18"
                type="number"
              />
              <span className="text-xs text-muted-foreground max-sm:hidden">bytes</span>
            </div>
            <div className="flex gap-2 max-sm:col-span-2 max-sm:flex-col">
              {([['Since', since, setSince, 'at or after'], ['Until', until, setUntil, 'before']] as const).map(([label, value, set, when]) => (
                <label key={label} className="flex items-center gap-1.5">
                  <span className="text-xs text-muted-foreground max-sm:w-8">{label}</span>
                  <Input
                    title={`Recorded ${when} this time, in your time zone`}
                    value={value}
                    onChange={e => set(e.target.value)}
                    className="invalid:border-destructive sm:w-52"
                    type="datetime-local"
                    max="9999-12-31T23:59"
                  />
                </label>
              ))}
            </div>
          </div>
        </div>
        {statusUnfinished && (
          <p role="status" className="text-xs text-muted-foreground">Type a whole status, such as 404 or 4xx.</p>
        )}
        {bodyTooShort && (
          <p role="status" className="text-xs text-muted-foreground">Type at least 3 characters to search bodies.</p>
        )}
      </div>

      {error && (
        <ErrorNotice what="traffic" error={error} stale={!!shown} onRetry={() => refetch()} className="m-3 md:mx-6" />
      )}

      {!shown ? (
        !error && <div className="min-h-0 flex-1 overflow-hidden p-3 md:px-6"><TableSkeleton label="Loading traffic" columns={7} rows={12} /></div>
      ) : rows.length === 0 ? (
        <div className="flex min-h-0 flex-1 overflow-auto">
          {hasFilters ? (
            <EmptyState
              icon={SearchX}
              title="No traffic matches these filters"
              action={
                <Button variant="outline" size="sm" onClick={clearFilters}>
                  Clear filters
                </Button>
              }
            />
          ) : (
            <EmptyState
              icon={Globe}
              title="No traffic captured yet"
              description="Requests appear here once agents send them through the ARTEX proxy."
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
                <SortHead label="Time" dir={sortDir('ts')} onToggle={() => toggleSort('ts')} className="hidden w-20 md:table-cell md:pl-6" />
                <TableHead className="w-16 max-md:pl-3">Method</TableHead>
                <SortHead label="Status" dir={sortDir('status')} onToggle={() => toggleSort('status')} className="w-18" />
                <TableHead className="hidden md:table-cell">Host</TableHead>
                <TableHead className="w-full">URL</TableHead>
                <TableHead className="hidden lg:table-cell">Type</TableHead>
                <TableHead className="hidden md:table-cell">Tag</TableHead>
                <SortHead label="Size" dir={sortDir('resp_len')} onToggle={() => toggleSort('resp_len')} className="hidden w-18 pr-3 text-right sm:table-cell md:pr-6" />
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
                    <TimeAgo ts={row.ts} />
                  </TableCell>
                  <TableCell className="max-md:pl-3">
                    <MethodBadge method={row.method} />
                  </TableCell>
                  <TableCell>
                    <StatusCode code={row.status} />
                  </TableCell>
                  <TableCell className="hidden max-w-48 truncate font-mono text-xs text-muted-foreground md:table-cell" title={row.host}>
                    {row.host}
                  </TableCell>
                  <TableCell className="max-w-0 font-mono text-xs max-sm:pr-3" title={displayUrl(row)}>
                    <button
                      type="button"
                      aria-expanded={selectedId === row.id}
                      className="block w-full truncate rounded text-left text-foreground -outline-offset-2"
                    >
                      <HighlightText text={displayUrl(row)} query={!bodySearch ? debouncedQuery : ''} />
                    </button>
                    <span className="mt-0.5 flex gap-2 text-muted-foreground md:hidden">
                      <span className="truncate">{row.host}</span>
                      <TimeAgo ts={row.ts} className="ml-auto shrink-0" />
                    </span>
                  </TableCell>
                  <TableCell className="hidden max-w-[120px] truncate text-xs text-muted-foreground lg:table-cell">
                    {shortContentType(row.content_type)}
                  </TableCell>
                  <TableCell className="hidden max-w-[140px] truncate font-mono text-xs text-muted-foreground md:table-cell">
                    <TagLabel row={row} />
                  </TableCell>
                  <TableCell className="hidden pr-3 text-right font-mono text-xs text-muted-foreground sm:table-cell md:pr-6">
                    {formatBytes(row.resp_len)}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </ScrollTable>
      )}

      <Pager page={page} totalPages={totalPages} onPage={setPage} />

      {selectedId !== null && (
        <DetailPanel
          id={selectedId}
          label="Exchange details"
          onClose={() => setSelectedId(null)}
          {...detailHeight}
          toolbar={
            <div role="group" aria-label="Pane" className="flex gap-1 md:hidden">
              {(['request', 'response'] as const).map(p => (
                <Button
                  key={p}
                  size="sm"
                  variant={pane === p ? 'secondary' : 'ghost'}
                  aria-pressed={pane === p}
                  onClick={() => setPane(p)}
                >
                  {p === 'request' ? 'Request' : 'Response'}
                </Button>
              ))}
            </div>
          }
        >
          {detail.data ? (
            <div className="flex min-h-0 flex-1 divide-border md:divide-x">
              <HttpPanel label="Request" content={detail.data.request} url={detail.data.url} className={cn('md:pl-3', pane !== 'request' && 'max-md:hidden')} />
              <HttpPanel label="Response" content={detail.data.response} decoded={detail.data.response_decoded} className={cn('md:pr-3', pane !== 'response' && 'max-md:hidden')} />
            </div>
          ) : detail.error ? (
            <ErrorNotice what="this exchange" error={detail.error} onRetry={() => detail.refetch()} className="m-3 md:mx-6" />
          ) : (
            <DetailSkeleton label="Loading exchange" />
          )}
        </DetailPanel>
      )}
    </div>
  )
}

function MethodBadge({ method }: { method: string }) {
  const variant = METHOD_VARIANT[method.toUpperCase()] ?? 'default'
  return (
    <Badge variant={variant} className="text-xs px-1.5 py-0">
      {method}
    </Badge>
  )
}

function StatusCode({ code }: { code: number }) {
  return <span className={cn('font-mono text-xs font-medium', statusColor(code))}>{code}</span>
}

function displayUrl(row: TrafficExchange): string {
  return row.url_template || row.url
}

function shortContentType(ct: string): string {
  if (!ct) return ''
  const semi = ct.indexOf(';')
  const base = semi >= 0 ? ct.slice(0, semi) : ct
  return base.replace('application/', '').replace('text/', '')
}

function HttpPanel({ label, content, url, decoded, className }: { label: string; content: string; url?: string; decoded?: boolean; className?: string }) {
  const [copied, setCopied] = useState(false)
  const [copiedCurl, setCopiedCurl] = useState(false)
  const { shown, note } = useMemo(() => formatHttp(content), [content])

  const copy = useCallback(async () => {
    if (!(await copyText(content))) return
    setCopied(true)
    setTimeout(() => setCopied(false), 1500)
    toast.success('Copied to clipboard')
  }, [content])

  const copyCurl = useCallback(async () => {
    const curl = buildCurl({ url: url ?? '', request: content })
    if ('error' in curl) {
      toast.error(`No curl command for this request: ${curl.error}`)
      return
    }
    if (!(await copyText(curl.command))) return
    setCopiedCurl(true)
    setTimeout(() => setCopiedCurl(false), 1500)
    toast.success('Copied curl command for bash, zsh or sh')
  }, [content, url])

  return (
    <div className={cn('flex min-w-0 flex-1 flex-col', className)}>
      <div className="flex items-center justify-between px-3 py-1">
        <span className="text-xs font-medium text-muted-foreground">{label}</span>
        <div className="flex items-center gap-1">
          {url !== undefined && (
            <Button
              variant="ghost"
              size="xs"
              onClick={copyCurl}
              aria-label="Copy as curl"
              title="Copy as a curl command for bash, zsh or sh. Do not paste it into PowerShell, cmd or fish, which read the quotes differently."
            >
              <Terminal />
              {copiedCurl ? 'Copied' : 'curl'}
            </Button>
          )}
          <Button variant="ghost" size="xs" onClick={copy} aria-label={`Copy ${label.toLowerCase()}`}>
            <Clipboard />
            {copied ? 'Copied' : 'Copy'}
          </Button>
        </div>
      </div>
      <div className="min-h-0 flex-1 overflow-auto px-3 pb-3">
        {decoded && <p className="pb-1 text-xs text-muted-foreground">Body decoded from its Content-Encoding.</p>}
        {note && <p className="pb-1 text-xs text-muted-foreground">{note}</p>}
        <pre className="font-mono text-xs leading-relaxed whitespace-pre-wrap break-all">
          {shown}
        </pre>
      </div>
    </div>
  )
}

// Drawing more than this at once freezes the page.
const MAX_SHOWN = 300_000
// Ordering text that changes direction takes many times the memory.
const MAX_BIDI_SHOWN = 30_000
const BIDI = /[\u0590-\u08FF\u200E\u200F\u202A-\u202E\u2066-\u2069\uFB1D-\uFDFF\uFE70-\uFEFC\u{10800}-\u{10FFF}\u{1E800}-\u{1EFFF}]/u
const MAX_HEADER_LINES = 1000

function formatHttp(raw: string): { shown: React.ReactNode; note?: string } {
  if (!raw) return { shown: <span className="text-muted-foreground">Empty</span> }
  const max = BIDI.test(raw) ? MAX_BIDI_SHOWN : MAX_SHOWN
  if (raw.length > max) {
    return { shown: raw.slice(0, max), note: `Showing the first ${max.toLocaleString()} characters. Copy takes all of it.` }
  }

  const end = /\r?\n\r?\n/.exec(raw)
  if (!end) return { shown: highlightHeaders(raw) }

  const { body, note } = formatBody(raw.slice(end.index + end[0].length).replace(/^[\r\n]+/, ''))
  return {
    shown: (
      <>
        {highlightHeaders(raw.slice(0, end.index))}
        {'\n'}
        {body}
      </>
    ),
    note,
  }
}

function highlightHeaders(text: string): React.ReactNode {
  const lines = text.split(/\r?\n/)
  return (
    <>
      {lines.slice(0, MAX_HEADER_LINES).map((line, i) => {
        if (i === 0) {
          const reqMatch = line.match(/^(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+(\S+)\s*(HTTP\/\S+)?$/)
          if (reqMatch) {
            return (
              <span key={i}>
                <span className="text-emerald-700 dark:text-emerald-400 font-semibold">{reqMatch[1]}</span>
                {' '}
                <span className="text-blue-700 dark:text-blue-400">{reqMatch[2]}</span>
                {reqMatch[3] && <span className="text-muted-foreground"> {reqMatch[3]}</span>}
                {'\n'}
              </span>
            )
          }
          const resMatch = line.match(/^(HTTP\/\S+)\s+(\d{3})\s*(.*)$/)
          if (resMatch) {
            const code = parseInt(resMatch[2], 10)
            const codeColor = code < 300 ? 'text-emerald-700 dark:text-emerald-400' : code < 400 ? 'text-blue-700 dark:text-blue-400' : code < 500 ? 'text-amber-700 dark:text-amber-400' : 'text-rose-700 dark:text-rose-400'
            return (
              <span key={i}>
                <span className="text-muted-foreground">{resMatch[1]}</span>
                {' '}
                <span className={`${codeColor} font-semibold`}>{resMatch[2]}</span>
                {resMatch[3] && <span className="text-muted-foreground"> {resMatch[3]}</span>}
                {'\n'}
              </span>
            )
          }
        }
        const colonIdx = line.indexOf(':')
        if (colonIdx > 0 && i > 0) {
          return (
            <span key={i}>
              <span className="text-violet-700 dark:text-violet-400">{line.slice(0, colonIdx)}</span>
              <span className="text-muted-foreground">:</span>
              <span className="text-foreground">{line.slice(colonIdx + 1)}</span>
              {'\n'}
            </span>
          )
        }
        return <span key={i}>{line}{'\n'}</span>
      })}
      {lines.length > MAX_HEADER_LINES && `${lines.slice(MAX_HEADER_LINES).join('\n')}\n`}
    </>
  )
}

function formatBody(body: string): { body: React.ReactNode; note?: string } {
  const trimmed = body.trim()
  if (!trimmed) return { body: null }

  let note
  if (/^[{[]/.test(trimmed) && /[}\]]$/.test(trimmed)) {
    try {
      const pretty = indentedJson(JSON.parse(trimmed))
      if (pretty !== undefined) return { body: highlightJson(pretty) }
      note = 'The JSON body is too large or nested too deeply to format, so it is shown as recorded.'
    } catch {
      // not valid JSON
    }
  }

  return { body: <span className="text-foreground">{body}</span>, note }
}

function highlightJson(json: string): React.ReactNode {
  return json.split('\n').map((line, i) => {
    const kvMatch = line.match(/^(\s*)"([^"]+)"(\s*:\s*)(.*)$/)
    if (kvMatch) {
      const [, indent, key, colon, value] = kvMatch
      return (
        <span key={i}>
          {indent}
          <span className="text-violet-700 dark:text-violet-400">"{key}"</span>
          <span className="text-muted-foreground">{colon}</span>
          {highlightJsonValue(value)}
          {'\n'}
        </span>
      )
    }
    return <span key={i} className="text-muted-foreground">{line}{'\n'}</span>
  })
}

function highlightJsonValue(value: string): React.ReactNode {
  const trimmed = value.trimEnd().replace(/,$/, '')
  const trailing = value.slice(trimmed.length)

  if (trimmed.startsWith('"')) return <><span className="text-amber-700 dark:text-amber-400">{trimmed}</span><span className="text-muted-foreground">{trailing}</span></>
  if (trimmed === 'true' || trimmed === 'false') return <><span className="text-emerald-700 dark:text-emerald-400">{trimmed}</span><span className="text-muted-foreground">{trailing}</span></>
  if (trimmed === 'null') return <><span className="text-rose-700 dark:text-rose-400">{trimmed}</span><span className="text-muted-foreground">{trailing}</span></>
  if (/^-?\d/.test(trimmed)) return <><span className="text-blue-700 dark:text-blue-400">{trimmed}</span><span className="text-muted-foreground">{trailing}</span></>
  return <span className="text-muted-foreground">{value}</span>
}

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function HighlightText({ text, query }: { text: string; query: string }) {
  if (!query) return <>{text}</>
  const parts = text.split(new RegExp(`(${escapeRegex(query)})`, 'gi'))
  return (
    <>
      {parts.map((p, i) =>
        p.toLowerCase() === query.toLowerCase()
          ? <mark key={i} className="bg-amber-500/30 text-inherit rounded-sm px-0.5">{p}</mark>
          : p
      )}
    </>
  )
}
