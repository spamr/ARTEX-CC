import { useQuery } from '@tanstack/react-query'
import { getEngagement } from '../lib/api'
import { getScope } from '../lib/api/scope'

export interface NavBadge {
  count: number
  urgent: boolean
  description: string
}

function hasHighSeverity(findingList: Record<string, unknown>[]): boolean {
  return findingList.some((f) => {
    const sev = f.severity as string
    return sev === 'critical' || sev === 'high'
  })
}

export function useNavBadges(): Record<string, NavBadge | undefined> {
  const { data: engagement } = useQuery({
    queryKey: ['engagement'],
    queryFn: getEngagement,
    refetchInterval: 30_000,
  })

  const { data: scopeEntries, isError: scopeError } = useQuery({
    queryKey: ['scope'],
    queryFn: getScope,
    refetchInterval: 30_000,
  })

  const badges: Record<string, NavBadge | undefined> = {}
  if (engagement && engagement.findings_total > 0) {
    const urgent = hasHighSeverity(engagement.finding_list)
    badges.findings = {
      count: engagement.findings_total,
      urgent,
      description: `${engagement.findings_total} recorded${urgent ? ', some critical or high' : ''}`,
    }
  }
  const pendingScope = scopeError ? 0 : (scopeEntries?.filter((e) => e.pending && !e.with_company).length ?? 0)
  if (pendingScope > 0) {
    badges.scope = { count: pendingScope, urgent: true, description: `${pendingScope} awaiting approval` }
  }
  return badges
}
