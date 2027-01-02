import { useMemo, useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import {
  Server,
  Shield,
  GitBranch,
  Layers,
  AlertCircle,
  Wrench,
  CheckCircle,
  Target,
  Crosshair,
  AlertTriangle,
  Activity as ActivityIcon,
  Lightbulb,
} from 'lucide-react'
import { ErrorNotice } from '../components/DataStates'
import { DashboardSkeleton } from '../components/skeletons/DashboardSkeleton'
import { Card, CardHeader, CardTitle, CardContent } from '../components/ui/card'
import { Badge, severityVariant } from '../components/ui/badge'
import { getEngagement, getActivity, getAssets } from '../lib/api'
import { cn } from '../lib/utils'
import { StatCard } from '../components/StatCard'
import { StatusBadge } from '../components/StatusBadge'
import { DashboardSignInNotice } from '../components/claude/DashboardSignInNotice'
import { TimeAgo } from '../components/TimeAgo'
import { Button } from '../components/ui/button'
import { Skeleton } from '../components/ui/skeleton'
import { freshRow, useFreshIds } from '../hooks/useFreshIds'
import type { Activity, EngagementData, EngagementGoal, GraphNode, IntentSummary, UnownedWarning, UnrestoredChange } from '../lib/types'
import { goalLabel } from '../lib/report'

function CardHeading({ icon: Icon, title, to }: { icon: typeof Server; title: string; to?: string }) {
  return (
    <CardHeader>
      <div className="flex items-center gap-2">
        <Icon className="size-4 shrink-0 text-muted-foreground" />
        <CardTitle className="min-w-0 text-sm">{title}</CardTitle>
        {to && (
          <Link to={to} aria-label={`View all: ${title}`} className="ml-auto rounded text-xs whitespace-nowrap @max-[10rem]/card-header:hidden text-muted-foreground hover:text-foreground hover:underline underline-offset-2">
            View all
          </Link>
        )}
      </div>
    </CardHeader>
  )
}

function SeverityBreakdown({ findings }: { findings: EngagementData['finding_list'] }) {
  const counts: Record<string, number> = {}
  for (const f of findings) {
    const sev = (f.severity as string) || 'unknown'
    counts[sev] = (counts[sev] || 0) + 1
  }
  const order = ['critical', 'high', 'medium', 'low', 'info']
  const present = order.filter((s) => counts[s])

  if (present.length === 0) return null

  return (
    <div className="flex gap-1.5 flex-wrap">
      {present.map((s) => (
        <Badge key={s} variant={severityVariant(s)}>
          {counts[s]} {s}
        </Badge>
      ))}
    </div>
  )
}

function ActivityFeed({ items, fresh }: { items: Activity[]; fresh: ReadonlySet<string | number> }) {
  if (items.length === 0) {
    return <p className="px-2 text-sm text-muted-foreground">Nothing yet. Tool calls by agents appear here as they happen.</p>
  }

  return (
    <ul>
      {items.map((a) => {
        const content = (
          <>
            {a.is_error ? (
              <AlertCircle aria-label="Error" className="mt-0.5 size-4 shrink-0 text-destructive" />
            ) : (
              <Wrench aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
            )}
            <div className="min-w-0 flex-1">
              <div className="flex items-baseline justify-between gap-2 text-xs">
                <span className="truncate font-medium text-foreground">{a.tool}</span>
                {a.created_at && <TimeAgo ts={a.created_at} className="shrink-0 text-muted-foreground" />}
              </div>
              <p className="truncate text-sm text-muted-foreground" title={a.summary}>{a.summary}</p>
            </div>
          </>
        )
        const row = 'flex items-start gap-3 rounded-md px-2 py-1.5'
        return (
          <li key={a.id} className={cn(fresh.has(a.id) && [freshRow, 'after:rounded-md'])}>
            {a.node_id ? (
              <Link to={`/graph?focus=${a.node_id}`} className={cn(row, 'transition-colors duration-150 hover:bg-muted')}>
                {content}
              </Link>
            ) : (
              <div className={row}>{content}</div>
            )}
          </li>
        )
      })}
    </ul>
  )
}

function GoalProgress({ goals }: { goals: EngagementGoal[] }) {
  return (
    <Card>
      <CardHeading icon={Target} title="Goals" />
      <CardContent>
        {goals.length === 0 ? (
          <p className="text-sm text-muted-foreground">No goals recorded yet.</p>
        ) : (
          <div className="space-y-2">
            {goals.map((g) => (
              <div key={g.id} className="flex items-start gap-3">
                <p className="min-w-0 flex-1 text-sm text-foreground">
                  {goalLabel(g)}
                </p>
                <StatusBadge domain="goal" value={g.state.includes('proven') && g.state !== 'disproven' ? 'proven' : g.state} dot />
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  )
}

function shortHolder(name: string): string {
  const m = name.match(/^chat\/(.{8}).{2,}$/)
  return m ? `chat/${m[1]}…` : name
}

function timeLeft(iso: string): string {
  const minutes = Math.floor((new Date(iso).getTime() - Date.now()) / 60_000)
  if (minutes < 1) return 'expiring'
  if (minutes < 60) return `${minutes}m left`
  return `${Math.floor(minutes / 60)}h ${minutes % 60}m left`
}

export function HintsCard({ hints, total }: { hints: GraphNode[]; total: number }) {
  const more = total - hints.length
  return (
    <Card>
      <CardHeading icon={Lightbulb} title="Hints" />
      <CardContent>
        <ul className="space-y-1 text-sm text-foreground">
          {hints.map((h) => (
            <li key={h.id}>{(h as any).label || (h as any).text || (h.payload?.text as string) || JSON.stringify(h.payload ?? h)}</li>
          ))}
        </ul>
        {more > 0 && (
          <Link to="/tasks" className="mt-2 inline-block text-xs text-muted-foreground hover:text-foreground">
            {more} more
          </Link>
        )}
      </CardContent>
    </Card>
  )
}

export function RunningIntents({ intents }: { intents: IntentSummary[] }) {
  return (
    <Card>
      <CardHeading icon={Wrench} title="Active intents" />
      <CardContent>
        {intents.length === 0 ? (
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <CheckCircle className="h-4 w-4" />
            <span>No active intents</span>
          </div>
        ) : (
          <div className="space-y-2">
            {intents.map((i) => (
              <div key={i.id} className="flex items-start gap-3">
                <div className="min-w-0 flex-1">
                  <p className="text-sm text-foreground">
                    {i.label || i.summary || i.text || `Intent #${i.id}`}
                  </p>
                  {i.claimed_by && (
                    <p className="text-xs text-muted-foreground">
                      <span className="font-mono" title={i.claimed_by}>{shortHolder(i.claimed_by)}</span>
                      {i.claim_expires_at && <> · {timeLeft(i.claim_expires_at)}</>}
                    </p>
                  )}
                  {i.claim_expired && (
                    <p className="text-xs text-muted-foreground">
                      claim lapsed
                      {i.previous_owner && (
                        <> (<span className="font-mono" title={i.previous_owner}>{shortHolder(i.previous_owner)}</span>)</>
                      )}
                    </p>
                  )}
                </div>
                <StatusBadge domain="intent" value={i.state} dot />
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  )
}

export function UnownedChangesBanner({ warning, changes }: { warning?: UnownedWarning; changes: UnrestoredChange[] }) {
  const ids = warning?.over_threshold ?? []
  if (!warning || ids.length === 0) return null
  const byID = new Map(changes.map((c) => [c.id, c]))
  const n = ids.length
  return (
    <div role="alert" className="rounded-lg border border-rose-200 dark:border-rose-800/50 bg-rose-50 dark:bg-rose-900/20 p-3 md:p-4">
      <div className="flex items-start gap-3">
        <AlertTriangle className="h-5 w-5 shrink-0 text-rose-500 mt-0.5" />
        <div className="min-w-0 text-sm">
          <p className="font-medium text-rose-700 dark:text-rose-300">
            {n === 1 ? '1 target change has' : `${n} target changes have`} had no live owner for over{' '}
            {warning.threshold_minutes} min and {n === 1 ? 'is' : 'are'} not restored
          </p>
          <ul className="mt-1 space-y-0.5 text-rose-700 dark:text-rose-300">
            {ids.map((id) => {
              const c = byID.get(id)
              const text = c ? `#${id} ${c.target}: ${c.resource}` : `#${id}`
              return (
                <li key={id} className="truncate">
                  {c?.intent_id ? (
                    <Link to={`/graph?focus=${c.intent_id}`} className="hover:underline underline-offset-2">{text}</Link>
                  ) : (
                    text
                  )}
                </li>
              )
            })}
          </ul>
        </div>
      </div>
    </div>
  )
}

function CoverageRing({ coverage, frontierOpen }: { coverage: Record<string, unknown>; frontierOpen: number }) {
  const entries = (typeof coverage.entries === 'number' ? coverage.entries : 0) as number
  // A risk class without an entry is a gap too, but not one of the entries.
  const unexamined = typeof coverage.unexamined === 'number' ? coverage.unexamined : 0
  const gaps = (typeof coverage.gaps === 'number' ? coverage.gaps : 0) - unexamined
  const tested = entries - gaps
  const total = entries + frontierOpen

  if (total === 0) {
    return (
      <Card className="gap-2">
        <CardHeading icon={Layers} title="Coverage" to="/coverage" />
        <CardContent>
          <div className="text-2xl font-semibold text-foreground">0</div>
          <div className="mt-1.5 text-sm text-muted-foreground">No coverage data yet</div>
        </CardContent>
      </Card>
    )
  }

  const size = 120
  const strokeWidth = 14
  const radius = (size - strokeWidth) / 2
  const circumference = 2 * Math.PI * radius

  const segments = [
    { value: Math.max(0, tested), color: 'text-emerald-500', label: 'Tested' },
    { value: gaps, color: 'text-amber-500', label: 'Needs follow-up' },
    { value: frontierOpen, color: 'text-muted-foreground/40', label: 'Unexamined' },
  ].filter(s => s.value > 0)

  let offset = 0
  const arcs = segments.map(s => {
    const pct = s.value / total
    const dash = pct * circumference
    const gap = circumference - dash
    const arc = { ...s, dashArray: `${dash} ${gap}`, dashOffset: -offset }
    offset += dash
    return arc
  })

  return (
    <Card className="gap-2">
      <CardHeading icon={Layers} title="Coverage" to="/coverage" />
      <CardContent className="@container">
        <div className="flex flex-col items-start gap-3 @[12rem]:flex-row @[12rem]:items-center @[12rem]:gap-4 @[15rem]:gap-6">
          <div className="relative size-20 shrink-0 @[15rem]:size-24">
            <svg viewBox={`0 0 ${size} ${size}`} className="size-full -rotate-90">
              {arcs.map((arc, idx) => (
                <circle
                  key={idx}
                  cx={size / 2}
                  cy={size / 2}
                  r={radius}
                  fill="none"
                  strokeWidth={strokeWidth}
                  className={`stroke-current ${arc.color}`}
                  strokeDasharray={arc.dashArray}
                  strokeDashoffset={arc.dashOffset}
                />
              ))}
            </svg>
            <div className="absolute inset-0 flex items-center justify-center">
              <span className="text-xl font-semibold tabular-nums text-foreground">{entries}</span>
            </div>
          </div>
          <div className="space-y-1.5 text-xs">
            {segments.map((s, idx) => (
              <div key={idx} className="flex items-center gap-2">
                <span className={`inline-block h-2.5 w-2.5 rounded-full bg-current ${s.color}`} />
                <span className="text-muted-foreground">
                  {s.label}: {s.value}
                </span>
              </div>
            ))}
          </div>
        </div>
      </CardContent>
    </Card>
  )
}

function IntentProgressBar({ done, running, open }: { done: number; running: number; open: number }) {
  const total = done + running + open
  if (total === 0) return null

  const pctDone = (done / total) * 100
  const pctRunning = (running / total) * 100

  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between text-xs text-muted-foreground">
        <span>Intent progress</span>
        <span>{done} done, {running} running, {open} open</span>
      </div>
      <div className="flex h-2 overflow-hidden rounded-full bg-muted">
        {pctDone > 0 && (
          <div
            className="bg-emerald-500"
            style={{ width: `${pctDone}%` }}
          />
        )}
        {pctRunning > 0 && (
          <div
            className="bg-blue-500"
            style={{ width: `${pctRunning}%` }}
          />
        )}
      </div>
    </div>
  )
}

function RecentFindings({ findings }: { findings: Record<string, unknown>[] }) {
  // The API lists findings oldest first, keyed by graph node id.
  const recent = useMemo(() => [...findings].sort((a, b) => Number(b.id) - Number(a.id)).slice(0, 5), [findings])
  const fresh = useFreshIds(useMemo(() => findings.map((f) => Number(f.id)), [findings]))

  return (
    <Card>
      <CardHeading icon={Shield} title="Recent findings" to="/findings" />
      <CardContent className="px-2">
        {recent.length === 0 ? (
          <p className="px-2 text-sm text-muted-foreground">No findings yet.</p>
        ) : (
          <ul>
            {recent.map((f) => {
              const severity = (f.severity as string) ?? 'info'
              const title = (f.name as string) || (f.label as string) || (f.summary as string) || 'Untitled finding'
              return (
                <li key={f.id as number} className={cn(fresh.has(f.id as number) && [freshRow, 'after:rounded-md'])}>
                  <Link
                    to={`/findings?id=${(f.finding_id as number) ?? f.id}`}
                    className="flex items-start gap-3 rounded-md px-2 py-1.5 transition-colors duration-150 hover:bg-muted"
                  >
                    <span className="flex w-16 shrink-0">
                      <Badge variant={severityVariant(severity)}>{severity}</Badge>
                    </span>
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-sm text-foreground" title={title}>{title}</p>
                      <p className="truncate text-xs text-muted-foreground">{f.vulnclass as string}</p>
                    </div>
                  </Link>
                </li>
              )
            })}
          </ul>
        )}
      </CardContent>
    </Card>
  )
}

const ACTIVITY_PAGE_SIZE = 10

export function Dashboard() {
  const [activityLimit, setActivityLimit] = useState(ACTIVITY_PAGE_SIZE)

  const engagement = useQuery({
    queryKey: ['engagement'],
    queryFn: getEngagement,
    refetchInterval: 10_000,
  })

  const assets = useQuery({
    queryKey: ['assets', 'dashboard-total'],
    queryFn: () => getAssets({ limit: '1' }),
    refetchInterval: 10_000,
  })

  const activity = useQuery({
    queryKey: ['activity', activityLimit],
    queryFn: () => getActivity({ limit: String(activityLimit) }),
    refetchInterval: 10_000,
    placeholderData: keepPreviousData,
  })
  const freshActivity = useFreshIds(
    useMemo(() => (activity.isPlaceholderData ? undefined : activity.data?.map(a => a.id)), [activity.data, activity.isPlaceholderData]),
    String(activityLimit),
  )

  const raw = engagement.data
  const e = raw ? {
    ...raw,
    running_intents: raw.running_intents ?? [],
    open_intents: raw.open_intents ?? [],
    goals: raw.goals ?? [],
    finding_list: raw.finding_list ?? [],
    recent_facts: raw.recent_facts ?? [],
    hints: raw.hints ?? [],
    task_credentials: raw.task_credentials ?? [],
    coverage: raw.coverage ?? {},
  } : undefined

  return (
    <div className="space-y-4 p-3 md:p-6">
      <h1 className="text-lg md:text-2xl font-semibold text-foreground">Dashboard</h1>
      <DashboardSignInNotice />

      {engagement.isLoading && <DashboardSkeleton />}
      {engagement.isError && (
        <ErrorNotice what="the engagement" error={engagement.error} stale={!!raw} onRetry={() => engagement.refetch()} />
      )}

      {e && (
        <>
          <UnownedChangesBanner warning={e.unowned_target_changes} changes={e.unrestored_target_changes ?? []} />

          {e.goal && (
            <div className="rounded-lg border border-border bg-background p-3 md:p-4">
              <div className="flex items-start gap-3">
                <Crosshair className="h-5 w-5 text-emerald-500 shrink-0 mt-0.5" />
                <div className="min-w-0">
                  <h2 className="text-sm font-semibold text-foreground">{e.goal}</h2>
                  {e.description && (
                    <p className="mt-0.5 text-xs text-muted-foreground line-clamp-2">{e.description}</p>
                  )}
                </div>
              </div>
            </div>
          )}

          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <StatCard icon={Server} title="Assets" value={assets.data?.total} to="/assets" />

            <StatCard icon={Shield} title="Findings" value={e.findings_total} to="/findings">
              <SeverityBreakdown findings={e.finding_list} />
            </StatCard>

            <StatCard icon={GitBranch} title="Graph" to="/graph" value={
              e.goals.length +
              e.open_intents.length +
              e.running_intents.length +
              e.done_intents_total +
              e.facts +
              e.findings_total
            }>
              <span>
                <span className="whitespace-nowrap">{e.goals.length} goals,</span>{' '}
                <span className="whitespace-nowrap">{e.open_intents.length + e.running_intents.length} active intents,</span>{' '}
                <span className="whitespace-nowrap">{e.facts} facts,</span>{' '}
                <span className="whitespace-nowrap">{e.findings_total} findings</span>
              </span>
            </StatCard>

            <CoverageRing coverage={e.coverage} frontierOpen={e.frontier_open} />
          </div>

          <IntentProgressBar
            done={e.done_intents_total}
            running={e.running_intents.length}
            open={e.open_intents.length}
          />

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <GoalProgress goals={e.goals} />
            <RunningIntents intents={[...e.running_intents, ...e.open_intents.filter((i) => i.claim_expired)]} />
          </div>

          {e.hints.length > 0 && <HintsCard hints={e.hints} total={e.hints_active ?? e.hints.length} />}
        </>
      )}

      <div className={cn('grid grid-cols-1 items-start gap-4', (e || engagement.isLoading) && 'lg:grid-cols-2')}>
        {e && <RecentFindings findings={e.finding_list} />}
        {engagement.isLoading && <Skeleton className="h-64 rounded-xl" />}
        <Card>
          <CardHeading icon={ActivityIcon} title="Recent activity" to="/activity" />
          <CardContent className="px-2">
            {activity.isLoading && (
              <div role="status" aria-label="Loading activity">
                {[1, 2, 3, 4, 5].map(i => (
                  <div key={i} className="flex h-12 items-start gap-3 px-2 py-1.5">
                    <Skeleton className="size-4 shrink-0" />
                    <div className="flex-1 space-y-1.5">
                      <Skeleton className="h-3 w-24" />
                      <Skeleton className="h-3.5 w-3/4" />
                    </div>
                  </div>
                ))}
              </div>
            )}
            {activity.isError && (
              <ErrorNotice what="activity" error={activity.error} stale={!!activity.data} onRetry={() => activity.refetch()} className="mx-2 mb-2" />
            )}
            {activity.data && (
              <>
                <ActivityFeed items={activity.data} fresh={freshActivity} />
                {(activity.isPlaceholderData || activity.data.length >= activityLimit) && (
                  <div className="mt-2 text-center">
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={activity.isPlaceholderData}
                      onClick={() => setActivityLimit(prev => prev + ACTIVITY_PAGE_SIZE)}
                    >
                      {activity.isPlaceholderData ? 'Loading...' : 'Load more activity'}
                    </Button>
                  </div>
                )}
              </>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
