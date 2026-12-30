import { useMemo } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Search as SearchIcon, SearchX, Shield, Server, GitBranch, Globe } from 'lucide-react'
import { EmptyState, ErrorNotice } from '../components/DataStates'
import { Page, PageHeader } from '../components/layout/PageHeader'
import { Input } from '../components/ui/input'
import { Skeleton } from '../components/ui/skeleton'
import { responseError } from '../lib/api'
import { cn } from '../lib/utils'

interface SearchResult {
  type: string
  id: number | string
  title: string
  subtitle: string
  url: string
}

const TYPE_ICONS: Record<string, typeof SearchIcon> = {
  finding: Shield,
  asset: Server,
  node: GitBranch,
  traffic: Globe,
}

const TYPE_LABELS: Record<string, string> = {
  finding: 'Findings',
  asset: 'Assets',
  node: 'Graph nodes',
  traffic: 'Traffic',
}

const TYPE_COLORS: Record<string, string> = {
  finding: 'text-rose-500',
  asset: 'text-amber-500',
  node: 'text-blue-500',
  traffic: 'text-emerald-500',
}

async function searchAPI(q: string): Promise<SearchResult[]> {
  const res = await fetch(`/api/search?q=${encodeURIComponent(q)}`)
  if (!res.ok) throw await responseError(res)
  const data = await res.json()
  return data.results ?? []
}

export default function Search() {
  const [searchParams, setSearchParams] = useSearchParams()
  const query = searchParams.get('q') ?? ''

  const { data: results, isLoading, isPlaceholderData, error, refetch } = useQuery({
    queryKey: ['search', query],
    queryFn: () => searchAPI(query),
    enabled: query.length >= 2,
    placeholderData: keepPreviousData,
  })

  const grouped = useMemo(() => {
    if (!results) return new Map<string, SearchResult[]>()
    const groups = new Map<string, SearchResult[]>()
    for (const r of results) {
      const list = groups.get(r.type) ?? []
      list.push(r)
      groups.set(r.type, list)
    }
    return groups
  }, [results])

  return (
    <Page>
      <PageHeader title="Search" />
      <div className="relative max-w-lg">
        <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
        <Input
          type="search"
          value={query}
          onChange={(e) => setSearchParams({ q: e.target.value }, { replace: true })}
          placeholder="Search findings, assets, nodes..."
          aria-label="Search the engagement"
          className="pl-8"
          autoFocus
        />
      </div>

      {query.length < 2 ? (
        <EmptyState
          icon={SearchIcon}
          title="Search the engagement"
          description="Type at least 2 characters to search findings, assets and graph nodes."
        />
      ) : (
        <>
          {error && <ErrorNotice what="search results" error={error} stale={!!results} onRetry={() => refetch()} />}
          {isLoading && (
            <div role="status" aria-label="Searching" className="space-y-2">
              {[1, 2, 3, 4].map(i => <Skeleton key={i} className="h-12 rounded-lg" />)}
            </div>
          )}
          {results && results.length === 0 && !isPlaceholderData && (
            <EmptyState icon={SearchX} title={`Nothing matches "${query}"`} description="Try a shorter term, a hostname or a vulnerability class." />
          )}
          {results && results.length > 0 && (
            <div className={cn('space-y-5 transition-opacity duration-150', isPlaceholderData && 'opacity-60')}>
              {[...grouped.entries()].map(([type, items]) => {
                const Icon = TYPE_ICONS[type] ?? SearchIcon
                return (
                  <section key={type}>
                    <h2 className="mb-1.5 flex items-center gap-2 text-sm font-semibold text-foreground">
                      <Icon className={cn('size-4', TYPE_COLORS[type] ?? 'text-muted-foreground')} />
                      {TYPE_LABELS[type] ?? type}
                      <span className="font-normal tabular-nums text-muted-foreground">{items.length}</span>
                    </h2>
                    <ul className="divide-y divide-border overflow-hidden rounded-lg border border-border bg-card">
                      {items.map((r) => (
                        <li key={`${r.type}-${r.id}`}>
                          <Link
                            to={r.url}
                            className="flex items-center gap-3 px-3 py-2 transition-colors duration-150 -outline-offset-2 hover:bg-muted/50"
                          >
                            <span className="min-w-0 flex-1">
                              <span className="block truncate text-sm font-medium text-foreground">{r.title}</span>
                              {r.subtitle && <span className="block truncate text-xs text-muted-foreground">{r.subtitle}</span>}
                            </span>
                            <span className="max-w-24 shrink-0 truncate text-xs text-muted-foreground">#{r.id}</span>
                          </Link>
                        </li>
                      ))}
                    </ul>
                  </section>
                )
              })}
            </div>
          )}
        </>
      )}
    </Page>
  )
}
