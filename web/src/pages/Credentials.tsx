import { useState, useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Eye, EyeOff, Copy, Key, SearchX, Download } from 'lucide-react'
import { getCredentials } from '../lib/api'
import { copyText } from '../lib/clipboard'
import { exportCredentialsCSV } from '../lib/export'
import { cn } from '../lib/utils'
import { EmptyState, ErrorNotice } from '../components/DataStates'
import { Page, PageHeader } from '../components/layout/PageHeader'
import { ScrollTable } from '../components/ScrollTable'
import { SearchField } from '../components/SearchField'
import { TableSkeleton } from '../components/skeletons/TableSkeleton'
import { Button } from '../components/ui/button'
import { SelectContent, SelectItem, SelectRoot, SelectTrigger, SelectValue } from '../components/ui/select'
import { Skeleton } from '../components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/table'
import { freshRow, useFreshIds } from '../hooks/useFreshIds'
import { toast } from 'sonner'

export default function Credentials() {
  const [filter, setFilter] = useState('')
  const [domainFilter, setDomainFilter] = useState('')
  const [revealed, setRevealed] = useState<Set<number>>(() => new Set())

  const { data: credentials, isLoading, error, refetch } = useQuery({
    queryKey: ['credentials'],
    queryFn: getCredentials,
  })

  const domains = useMemo(() => {
    if (!credentials) return []
    return [...new Set(credentials.map(c => c.domain))].sort()
  }, [credentials])

  const filtered = useMemo(() => {
    if (!credentials) return []
    let list = credentials
    if (domainFilter) list = list.filter(c => c.domain === domainFilter)
    if (filter) {
      const q = filter.toLowerCase()
      list = list.filter(
        (c) =>
          c.domain.toLowerCase().includes(q) ||
          c.username.toLowerCase().includes(q) ||
          (c.source ?? '').toLowerCase().includes(q) ||
          (c.note ?? '').toLowerCase().includes(q),
      )
    }
    return list
  }, [credentials, domainFilter, filter])

  const fresh = useFreshIds(useMemo(() => credentials?.map(c => c.id), [credentials]))
  const clearFilters = () => {
    setFilter('')
    setDomainFilter('')
  }

  function toggleReveal(id: number) {
    setRevealed((prev) => {
      const next = new Set(prev)
      if (next.has(id)) {
        next.delete(id)
      } else {
        next.add(id)
      }
      return next
    })
  }

  async function copyPassword(password: string) {
    if (await copyText(password)) toast.success('Password copied')
  }

  return (
    <Page>
      <PageHeader
        title="Credentials"
        count={credentials?.length}
        actions={
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              exportCredentialsCSV(filtered)
              toast.success('Credentials exported (passwords excluded)')
            }}
            disabled={filtered.length === 0}
            title="Export credentials as CSV (passwords excluded)"
          >
            <Download /> Export
          </Button>
        }
      />

      {error && <ErrorNotice what="credentials" error={error} stale={!!credentials} onRetry={() => refetch()} />}

      {isLoading && (
        <>
          <Skeleton className="h-8 w-full sm:max-w-sm" />
          <TableSkeleton label="Loading credentials" columns={5} rows={5} />
        </>
      )}

      {credentials && credentials.length === 0 && (
        <EmptyState
          icon={Key}
          title="No credentials yet"
          description="Logins that agents find and save during the engagement appear here."
        />
      )}

      {credentials && credentials.length > 0 && (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <SearchField value={filter} onChange={setFilter} placeholder="Search credentials..." />
            {domains.length > 1 && (
              <SelectRoot value={domainFilter || 'all'} onValueChange={v => setDomainFilter(v === 'all' ? '' : v)}>
                <SelectTrigger aria-label="Domain" className="max-w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All domains</SelectItem>
                  {domains.map(d => (
                    <SelectItem key={d} value={d}>
                      {d} <span className="tabular-nums text-muted-foreground">{credentials.filter(c => c.domain === d).length}</span>
                    </SelectItem>
                  ))}
                </SelectContent>
              </SelectRoot>
            )}
            {(filter || domainFilter) && (
              <span className="text-xs tabular-nums text-muted-foreground">
                {filtered.length} of {credentials.length}
              </span>
            )}
          </div>

          {filtered.length === 0 ? (
            <EmptyState
              icon={SearchX}
              title="No credentials match these filters"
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
                    <TableHead className="pl-3">Username</TableHead>
                    <TableHead>Password</TableHead>
                    <TableHead>Domain</TableHead>
                    <TableHead>Source</TableHead>
                    <TableHead className="w-full">Note</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filtered.map((cred) => {
                    const shown = revealed.has(cred.id)
                    return (
                      <TableRow key={cred.id} className={cn(fresh.has(cred.id) && freshRow)}>
                        <TableCell className="max-w-36 truncate pl-3 font-mono text-foreground sm:max-w-xs" title={cred.username}>{cred.username}</TableCell>
                        <TableCell className="py-1">
                          <div className="flex items-center gap-0.5">
                            <span className={cn('mr-1', cred.password_error ? 'text-xs whitespace-normal text-destructive' : 'font-mono text-foreground')}>
                              {cred.password_error ?? (shown ? (cred.password ?? '') : '••••••••')}
                            </span>
                            {!cred.password_error && (
                              <Button
                                variant="ghost"
                                size="icon-sm"
                                onClick={() => toggleReveal(cred.id)}
                                aria-label={`${shown ? 'Hide' : 'Show'} password for ${cred.username}`}
                                title={shown ? 'Hide password' : 'Show password'}
                                className="text-muted-foreground"
                              >
                                {shown ? <EyeOff /> : <Eye />}
                              </Button>
                            )}
                            {cred.password && (
                              <Button
                                variant="ghost"
                                size="icon-sm"
                                onClick={() => copyPassword(cred.password!)}
                                aria-label={`Copy password for ${cred.username}`}
                                title="Copy password"
                                className="text-muted-foreground"
                              >
                                <Copy />
                              </Button>
                            )}
                          </div>
                        </TableCell>
                        <TableCell className="text-foreground">{cred.domain}</TableCell>
                        <TableCell className="text-muted-foreground">{cred.source ?? ''}</TableCell>
                        <TableCell className="text-muted-foreground">{cred.note ?? ''}</TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </ScrollTable>
          )}
        </>
      )}
    </Page>
  )
}
