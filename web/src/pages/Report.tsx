import { useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Download, Printer } from 'lucide-react'
import { Button } from '../components/ui/button'
import { Badge, severityVariant } from '../components/ui/badge'
import { Skeleton } from '../components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/table'
import { ErrorNotice } from '../components/DataStates'
import { Page, PageHeader } from '../components/layout/PageHeader'
import { ScrollTable } from '../components/ScrollTable'
import { getEngagement, getFindings, getAssets, getActivity, getHints } from '../lib/api'
import {
  generateFullReport,
  goalLabel,
  goalStatus,
  goalsMet,
  hintLabel,
  hintStatus,
  sortBySeverity,
  wrapHtmlDocument,
} from '../lib/report'
import { downloadFile } from '../lib/export'
import { markdownToHtml } from '../lib/markdown'
import { formatLocation } from '../lib/format'
import { toast } from 'sonner'
import type { Activity, Asset, EngagementData, Finding } from '../lib/types'

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'] as const

function SeverityTable({ findings }: { findings: Finding[] }) {
  const active = findings.filter(f => !f.dismissed && !f.merged_into)
  const counts = {
    critical: active.filter(f => f.severity === 'critical').length,
    high: active.filter(f => f.severity === 'high').length,
    medium: active.filter(f => f.severity === 'medium').length,
    low: active.filter(f => f.severity === 'low').length,
    info: active.filter(f => f.severity === 'info').length,
  }

  return (
    <ScrollTable framed={false}><Table>
        <TableHeader>
          <TableRow>
            <TableHead>Severity</TableHead>
            <TableHead className="text-right">Count</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {SEVERITY_ORDER.map(sev => (
            <TableRow key={sev}>
              <TableCell>
                <Badge variant={severityVariant(sev)}>{sev}</Badge>
              </TableCell>
              <TableCell className="text-right font-medium text-foreground">
                {counts[sev]}
              </TableCell>
            </TableRow>
          ))}
          <TableRow className="font-semibold">
            <TableCell className="text-foreground">Total (active)</TableCell>
            <TableCell className="text-right text-foreground">{active.length}</TableCell>
          </TableRow>
        </TableBody>
      </Table></ScrollTable>
  )
}

function StatsTable({ engagement, assets, findings }: { engagement: EngagementData; assets: Asset[]; findings: Finding[] }) {
  const intentsTotal = engagement.done_intents_total + engagement.open_intents.length + engagement.running_intents.length

  const rows = [
    ['Assets discovered', String(assets.length)],
    ['Findings dismissed or merged', String(findings.filter(f => f.dismissed || f.merged_into).length)],
    ['Goals met / total', goalsMet(engagement.goals)],
    ['Intents completed / total', `${engagement.done_intents_total} / ${intentsTotal}`],
    ['Open intents', String(engagement.open_intents.length)],
    ['Running intents', String(engagement.running_intents.length)],
  ]

  return (
    <ScrollTable framed={false}><Table>
        <TableHeader>
          <TableRow>
            <TableHead>Metric</TableHead>
            <TableHead className="text-right">Value</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map(([label, value]) => (
            <TableRow key={label}>
              <TableCell className="text-muted-foreground">{label}</TableCell>
              <TableCell className="text-right font-medium text-foreground">{value}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table></ScrollTable>
  )
}

function FindingsTable({ findings }: { findings: Finding[] }) {
  const active = sortBySeverity(findings.filter(f => !f.dismissed && !f.merged_into))

  if (active.length === 0) {
    return <p className="text-sm text-muted-foreground">No active findings.</p>
  }

  return (
    <ScrollTable framed={false}><Table>
        <TableHeader>
          <TableRow>
            <TableHead>#</TableHead>
            <TableHead>Severity</TableHead>
            <TableHead>Class</TableHead>
            <TableHead>Summary</TableHead>
            <TableHead>Status</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {active.map((f, i) => (
            <TableRow key={f.id}>
              <TableCell className="text-muted-foreground">{i + 1}</TableCell>
              <TableCell>
                <Badge variant={severityVariant(f.severity)}>{f.severity}</Badge>
              </TableCell>
              <TableCell className="font-medium text-foreground">{f.vulnclass}</TableCell>
              <TableCell className="min-w-64 whitespace-normal text-muted-foreground">
                {f.summary}
                {f.location && <div className="font-mono text-xs [overflow-wrap:anywhere]">{formatLocation(f.location)}</div>}
              </TableCell>
              <TableCell className="text-muted-foreground">{f.status}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table></ScrollTable>
  )
}

function AssetInventory({ assets }: { assets: Asset[] }) {
  const byType = useMemo(() => {
    const map = new Map<string, Asset[]>()
    for (const a of assets) {
      const list = map.get(a.type) ?? []
      list.push(a)
      map.set(a.type, list)
    }
    return map
  }, [assets])

  if (assets.length === 0) {
    return <p className="text-sm text-muted-foreground">No assets discovered.</p>
  }

  return (
    <div className="space-y-4">
      <ScrollTable framed={false}><Table>
          <TableHeader>
            <TableRow>
              <TableHead>Type</TableHead>
              <TableHead className="text-right">Count</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {Array.from(byType).map(([type, list]) => (
              <TableRow key={type}>
                <TableCell className="text-foreground">{type}</TableCell>
                <TableCell className="text-right font-medium text-foreground">{list.length}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table></ScrollTable>

      {Array.from(byType).map(([type, list]) => (
        <div key={type}>
          <h4 className="text-sm font-semibold text-foreground mb-1">{type}</h4>
          <ScrollTable framed={false}><Table>
              <TableHeader>
                <TableRow>
                  <TableHead>ID</TableHead>
                  <TableHead>Label</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {list.map(a => (
                  <TableRow key={a.id}>
                    <TableCell className="text-muted-foreground">{a.id}</TableCell>
                    <TableCell className="text-foreground">{a.label}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table></ScrollTable>
        </div>
      ))}
    </div>
  )
}

function ActivitySummary({ activity }: { activity: Activity[] }) {
  const significant = activity.filter(a => a.kind !== 'noop' && (a.summary ?? '').trim().length > 0).slice(0, 50)

  if (significant.length === 0) {
    return <p className="text-sm text-muted-foreground">No significant activity recorded.</p>
  }

  return (
    <ScrollTable framed={false}><Table>
        <TableHeader>
          <TableRow>
            <TableHead>Time</TableHead>
            <TableHead>Tool</TableHead>
            <TableHead>Kind</TableHead>
            <TableHead>Summary</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {significant.map(a => (
            <TableRow key={a.id}>
              <TableCell className="text-muted-foreground">
                {a.created_at ? a.created_at.split('T')[0] : ''}
              </TableCell>
              <TableCell className="text-foreground">{a.tool}</TableCell>
              <TableCell>
                <Badge variant={a.is_error ? 'critical' : 'default'}>{a.kind}</Badge>
              </TableCell>
              <TableCell className="text-muted-foreground max-w-lg truncate" title={a.summary}>{a.summary}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table></ScrollTable>
  )
}

function GoalsTable({ engagement }: { engagement: EngagementData }) {
  if (engagement.goals.length === 0) return null

  return (
    <div>
      <h3 className="text-base font-semibold text-foreground mb-2">Goals</h3>
      <ScrollTable framed={false}><Table>
          <TableHeader>
            <TableRow>
              <TableHead>Goal</TableHead>
              <TableHead>Status</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {engagement.goals.map(g => {
              const label = goalLabel(g)
              return (
                <TableRow key={g.id}>
                  <TableCell className="whitespace-normal text-foreground">
                    {label}
                    {g.state === 'abandoned' && g.waive_reason && (
                      <p className="whitespace-pre-line wrap-anywhere text-muted-foreground">{g.waive_reason}</p>
                    )}
                  </TableCell>
                  <TableCell>
                    <Badge variant={g.state === 'met' ? 'get' : 'default'}>{goalStatus(g)}</Badge>
                  </TableCell>
                </TableRow>
              )
            })}
          </TableBody>
        </Table></ScrollTable>
    </div>
  )
}

export default function Report() {
  const engagementQ = useQuery({ queryKey: ['engagement'], queryFn: getEngagement })
  const findingsQ = useQuery({ queryKey: ['findings'], queryFn: getFindings })
  const assetsQ = useQuery({
    queryKey: ['assets', 'report'],
    queryFn: () => getAssets({ limit: '1000' }),
  })
  const activityQ = useQuery({
    queryKey: ['activity', 'report'],
    queryFn: () => getActivity({ limit: '200' }),
  })
  const hintsQ = useQuery({ queryKey: ['hints'], queryFn: getHints })

  const isLoading = engagementQ.isLoading || findingsQ.isLoading || assetsQ.isLoading || activityQ.isLoading || hintsQ.isLoading
  const failed = [engagementQ, findingsQ, assetsQ, activityQ, hintsQ].filter(q => q.isError)
  const missing = failed.some(q => !q.data)

  const rawEngagement = engagementQ.data
  const engagement = rawEngagement ? {
    ...rawEngagement,
    running_intents: rawEngagement.running_intents ?? [],
    open_intents: rawEngagement.open_intents ?? [],
    goals: rawEngagement.goals ?? [],
    finding_list: rawEngagement.finding_list ?? [],
    recent_facts: rawEngagement.recent_facts ?? [],
    hints: hintsQ.data ?? [],
    task_credentials: rawEngagement.task_credentials ?? [],
  } : undefined
  const findings = findingsQ.data ?? []
  const assets = assetsQ.data?.assets ?? []
  const activity = activityQ.data ?? []
  const now = new Date().toISOString().split('T')[0]

  function handleDownloadMarkdown() {
    if (!engagement) return
    const md = generateFullReport(engagement, findings, assets, activity)
    downloadFile(md, `engagement-report-${now}.md`, 'text/markdown')
    toast.success('Report downloaded as Markdown')
  }

  function handleDownloadHtml() {
    if (!engagement) return
    const md = generateFullReport(engagement, findings, assets, activity)
    const bodyHtml = markdownToHtml(md)
    const html = wrapHtmlDocument(bodyHtml, 'Engagement Report')
    downloadFile(html, `engagement-report-${now}.html`, 'text/html')
    toast.success('Report downloaded as HTML')
  }

  return (
    <Page>
      <PageHeader
        title="Engagement report"
        className="no-print print:hidden"
        actions={
          <>
            <Button variant="outline" size="sm" onClick={handleDownloadMarkdown} disabled={isLoading || missing}>
              <Download /> Markdown
            </Button>
            <Button variant="outline" size="sm" onClick={handleDownloadHtml} disabled={isLoading || missing}>
              <Download /> HTML
            </Button>
            <Button variant="outline" size="sm" onClick={() => window.print()} disabled={isLoading || missing}>
              <Printer /> Print
            </Button>
          </>
        }
      />

      {failed.length > 0 && (
        <ErrorNotice
          what="report data"
          error={failed[0].error!}
          stale={!missing}
          onRetry={() => failed.forEach(q => q.refetch())}
          className="no-print print:hidden"
        />
      )}

      {isLoading ? (
        <div role="status" aria-label="Loading report" className="space-y-8 rounded-lg border border-border p-4 md:p-8">
          <div className="space-y-3 border-b border-border pb-6">
            <Skeleton className="h-7 w-56" />
            <Skeleton className="h-5 w-full max-w-md" />
          </div>
          <div className="grid gap-6 md:grid-cols-2">
            <Skeleton className="h-64 rounded-lg" />
            <Skeleton className="h-64 rounded-lg" />
          </div>
          <Skeleton className="h-64 rounded-lg" />
        </div>
      ) : (
        !missing && (
      <div className="report-preview rounded-lg border border-border bg-background p-4 md:p-8 space-y-8">
        <div className="border-b border-border pb-6">
          <h2 className="text-2xl font-bold text-foreground">Engagement Report</h2>
          {engagement?.goal && (
            <p className="mt-2 text-lg text-foreground">{engagement.goal}</p>
          )}
          {engagement?.description && (
            <p className="mt-1 text-sm text-muted-foreground">{engagement.description}</p>
          )}
          <p className="mt-2 text-xs text-muted-foreground">Generated: {now}</p>
        </div>

        <section>
          <h2 className="text-lg font-semibold text-foreground mb-3">Executive Summary</h2>
          <div className="grid gap-6 md:grid-cols-2">
            <div className="rounded-lg border border-border overflow-hidden">
              <div className="border-b border-border bg-muted px-3 py-2">
                <h3 className="text-sm font-semibold text-foreground">Findings by Severity</h3>
              </div>
              <SeverityTable findings={findings} />
            </div>
            {engagement && (
              <div className="rounded-lg border border-border overflow-hidden">
                <div className="border-b border-border bg-muted px-3 py-2">
                  <h3 className="text-sm font-semibold text-foreground">Key Statistics</h3>
                </div>
                <StatsTable engagement={engagement} assets={assets} findings={findings} />
              </div>
            )}
          </div>
        </section>

        <section>
          <h2 className="text-lg font-semibold text-foreground mb-3">Findings</h2>
          <div className="rounded-lg border border-border overflow-hidden">
            <FindingsTable findings={findings} />
          </div>
        </section>

        <section>
          <h2 className="text-lg font-semibold text-foreground mb-3">Asset Inventory</h2>
          <div className="rounded-lg border border-border p-3 md:p-4 overflow-hidden">
            <AssetInventory assets={assets} />
          </div>
        </section>

        {engagement && (
          <section>
            <h2 className="text-lg font-semibold text-foreground mb-3">Coverage and Methodology</h2>
            <div className="rounded-lg border border-border p-3 md:p-4 space-y-4">
              <GoalsTable engagement={engagement} />
              {engagement.hints.length > 0 && (
                <div>
                  <h3 className="text-base font-semibold text-foreground mb-2">Hints</h3>
                  <ul className="list-disc pl-5 text-sm text-muted-foreground space-y-1">
                    {engagement.hints.map(h => (
                      <li key={h.id}>
                        {hintLabel(h)} <span className="text-xs">({hintStatus(h)})</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </section>
        )}

        <section>
          <h2 className="text-lg font-semibold text-foreground mb-3">Activity Summary</h2>
          <div className="rounded-lg border border-border overflow-hidden">
            <ActivitySummary activity={activity} />
          </div>
        </section>
      </div>
        )
      )}
    </Page>
  )
}
