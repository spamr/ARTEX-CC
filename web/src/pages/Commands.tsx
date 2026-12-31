import { Fragment, useMemo, useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { ChevronRight, SearchX, Terminal, TriangleAlert, Wrench, X } from 'lucide-react'
import { EmptyState, ErrorNotice } from '../components/DataStates'
import { Page, PageHeader } from '../components/layout/PageHeader'
import { ScrollTable } from '../components/ScrollTable'
import { SearchField } from '../components/SearchField'
import { TableSkeleton } from '../components/skeletons/TableSkeleton'
import { StatCard } from '../components/StatCard'
import { TimeAgo } from '../components/TimeAgo'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Select } from '../components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/table'
import { InputBlock, ResultBlock } from '../components/chat/tools'
import { callSummary, inOrder } from '../lib/call-text'
import { freshRow, useFreshIds } from '../hooks/useFreshIds'
import { getCommands, getCommandStats, type CommandEntry } from '../lib/api/commands'
import { getConversations } from '../lib/api/chat'
import { cn } from '../lib/utils'

const PAGE_SIZE = 200

function shortTool(name: string) {
  return name.replace(/^mcp__artex__/, '')
}

const rowKey = (e: CommandEntry) => `${e.conversation_id}:${e.seq}`

function CommandRow({ entry, fresh }: { entry: CommandEntry; fresh: boolean }) {
  const [open, setOpen] = useState(false)
  const arg = callSummary(entry.tool_name, entry.input)
  return (
    <Fragment>
      <TableRow
        onClick={() => setOpen(v => !v)}
        className={cn('cursor-pointer', entry.is_error && 'bg-destructive/5 hover:bg-destructive/10', fresh && freshRow)}
      >
        <TableCell className="py-1 pl-3">
          <button type="button" aria-expanded={open} className="flex items-center gap-2 rounded py-1 font-mono text-xs text-sky-700 dark:text-sky-400">
            <ChevronRight className={cn('size-3.5 text-muted-foreground transition-transform duration-150', open && 'rotate-90')} />
            {shortTool(entry.tool_name)}
          </button>
        </TableCell>
        <TableCell className="w-full max-w-0 min-w-40 text-xs">
          <div className={cn('truncate font-mono text-muted-foreground', inOrder)} title={arg}>{arg}</div>
        </TableCell>
        <TableCell>{entry.is_error && <Badge variant="critical">error</Badge>}</TableCell>
        <TableCell className="text-xs text-muted-foreground"><TimeAgo ts={entry.time} /></TableCell>
        <TableCell className="hidden max-w-48 truncate text-xs md:table-cell">
          <Link
            to={`/chat?c=${encodeURIComponent(entry.conversation_id)}`}
            onClick={e => e.stopPropagation()}
            className="hover:underline underline-offset-2"
          >
            {entry.conversation_title || entry.conversation_id}
          </Link>
        </TableCell>
      </TableRow>
      {open && (
        <TableRow className="hover:bg-transparent">
          <TableCell colSpan={5} className="pl-9 whitespace-normal">
            <div className="space-y-2 py-1">
              <p className="flex flex-wrap gap-x-3 text-xs text-muted-foreground">
                <span>{new Date(entry.time).toLocaleString()}</span>
                <Link to={`/chat?c=${encodeURIComponent(entry.conversation_id)}`} className="underline underline-offset-2 hover:text-foreground md:hidden">
                  {entry.conversation_title || entry.conversation_id}
                </Link>
              </p>
              <InputBlock input={entry.input} />
              {entry.output_preview && (
                <ResultBlock content={entry.output_preview} isError={entry.is_error} />
              )}
            </div>
          </TableCell>
        </TableRow>
      )}
    </Fragment>
  )
}

export default function Commands() {
  const [limit, setLimit] = useState(PAGE_SIZE)
  const [tool, setTool] = useState('')
  const [conv, setConv] = useState('')
  const [errorsOnly, setErrorsOnly] = useState(false)
  const [search, setSearch] = useState('')

  const stats = useQuery({ queryKey: ['commands', 'stats'], queryFn: getCommandStats, refetchInterval: 15_000 })
  const conversations = useQuery({ queryKey: ['conversations'], queryFn: getConversations })
  const list = useQuery({
    queryKey: ['commands', limit, tool, conv, errorsOnly],
    queryFn: () => getCommands({ limit, tool, conv, error: errorsOnly }),
    refetchInterval: 15_000,
    placeholderData: keepPreviousData,
  })

  const titles = useMemo(() => new Map((conversations.data ?? []).map(c => [c.id, c.title])), [conversations.data])
  const toolNames = useMemo(() => Object.keys(stats.data?.by_tool ?? {}).sort(), [stats.data])
  const convIds = useMemo(() => Object.keys(stats.data?.by_conversation ?? {}), [stats.data])
  const topTools = useMemo(
    () => Object.entries(stats.data?.by_tool ?? {}).sort((a, b) => b[1] - a[1]).slice(0, 3),
    [stats.data],
  )

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    if (!q) return list.data ?? []
    return (list.data ?? []).filter(
      e =>
        e.tool_name.toLowerCase().includes(q) ||
        e.conversation_title.toLowerCase().includes(q) ||
        callSummary(e.tool_name, e.input).toLowerCase().includes(q) ||
        e.output_preview.toLowerCase().includes(q),
    )
  }, [list.data, search])

  const hasFilters = tool || conv || errorsOnly || search
  const clearFilters = () => {
    setTool('')
    setConv('')
    setErrorsOnly(false)
    setSearch('')
  }
  const fresh = useFreshIds(
    useMemo(() => (list.isPlaceholderData ? undefined : list.data?.map(rowKey)), [list.data, list.isPlaceholderData]),
    JSON.stringify([limit, tool, conv, errorsOnly]),
  )

  return (
    <Page>
      <PageHeader title="Commands" />

      {stats.isError && <ErrorNotice what="command totals" error={stats.error} stale={!!stats.data} onRetry={() => stats.refetch()} />}

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
        <StatCard icon={Terminal} title="Total commands" value={stats.data?.total} />
        <StatCard icon={TriangleAlert} title="Errors" value={stats.data?.error_count} />
        <div className="col-span-2 sm:col-span-1">
          <StatCard icon={Wrench} title="Tools used" value={stats.data && toolNames.length}>
            {topTools.length > 0 && (
              <span className="line-clamp-2 text-xs tabular-nums">
                {topTools.map(([name, count]) => `${shortTool(name)} ${count}`).join(', ')}
              </span>
            )}
          </StatCard>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <SearchField value={search} onChange={setSearch} placeholder="Search commands, output..." />
        <Select value={tool} onChange={e => setTool(e.target.value)} aria-label="Tool">
          <option value="">All tools</option>
          {toolNames.map(t => (
            <option key={t} value={t}>{shortTool(t)}</option>
          ))}
        </Select>
        <Select value={conv} onChange={e => setConv(e.target.value)} aria-label="Conversation" className="max-w-full sm:max-w-56">
          <option value="">All conversations</option>
          {convIds.map(id => (
            <option key={id} value={id}>{titles.get(id) || id}</option>
          ))}
        </Select>
        <Button
          variant={errorsOnly ? 'secondary' : 'outline'}
          aria-pressed={errorsOnly}
          onClick={() => setErrorsOnly(v => !v)}
          className={cn(errorsOnly && 'ring-1 ring-foreground/40')}
        >
          Errors only
        </Button>
        {hasFilters && (
          <Button variant="ghost" size="sm" onClick={clearFilters}>
            <X /> Clear filters
          </Button>
        )}
      </div>

      {list.isError && <ErrorNotice what="commands" error={list.error} stale={!!list.data} onRetry={() => list.refetch()} />}

      {list.isLoading && <TableSkeleton label="Loading commands" columns={4} rows={10} />}

      {list.data && (
        <div className="space-y-2">
          <p className="text-xs tabular-nums text-muted-foreground">
            {filtered.length} of {stats.data?.total ?? list.data.length} commands
          </p>
          {filtered.length === 0 ? (
            hasFilters ? (
              <EmptyState
                icon={SearchX}
                title="No commands match these filters"
                className="border"
                action={
                  <Button variant="outline" size="sm" onClick={clearFilters}>
                    Clear filters
                  </Button>
                }
              />
            ) : (
              <EmptyState
                icon={Terminal}
                title="No commands yet"
                description="Every tool call made in a chat conversation is listed here."
                className="border"
                action={
                  <Button variant="outline" size="sm" asChild>
                    <Link to="/chat">Open Chat</Link>
                  </Button>
                }
              />
            )
          ) : (
            <ScrollTable className={cn('transition-opacity duration-150', list.isPlaceholderData && 'opacity-60')}>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="pl-9">Tool</TableHead>
                    <TableHead>Argument</TableHead>
                    <TableHead><span className="sr-only">Result</span></TableHead>
                    <TableHead>Time</TableHead>
                    <TableHead className="hidden md:table-cell">Conversation</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filtered.map(e => (
                    <CommandRow key={rowKey(e)} entry={e} fresh={fresh.has(rowKey(e))} />
                  ))}
                </TableBody>
              </Table>
            </ScrollTable>
          )}
          {list.data.length >= limit && (
            <div className="text-center">
              <Button variant="outline" size="sm" onClick={() => setLimit(l => l + PAGE_SIZE)}>
                Load more
              </Button>
            </div>
          )}
        </div>
      )}
    </Page>
  )
}
