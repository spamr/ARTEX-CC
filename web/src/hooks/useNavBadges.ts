import { useLayoutEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { getEngagement } from '../lib/api'
import { getApprovalCount } from '../lib/api/intercept'
import { getScope } from '../lib/api/scope'

export interface NavBadge {
  count: number
  urgent: boolean
  description: string
  // For a moment after the count rose, so the badge can move once.
  arriving?: boolean
}

export const approvalCount = {
  queryKey: ['approvals', 'count'],
  queryFn: getApprovalCount,
  refetchInterval: 30_000,
}

export const badgeArrival = 'animate-in fade-in-0 zoom-in-50 duration-200 ease-out'

// The first count is where the page starts, not an arrival.
function useArriving(count: number | undefined): boolean {
  const [arriving, setArriving] = useState(false)
  const last = useRef(count)
  useLayoutEffect(() => {
    const rose = count !== undefined && last.current !== undefined && count > last.current
    last.current = count
    setArriving(rose)
    if (!rose) return
    const timer = setTimeout(() => setArriving(false), 250)
    return () => clearTimeout(timer)
  }, [count])
  return arriving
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

  const { data: approvals, isError: approvalError } = useQuery(approvalCount)
  const arriving = useArriving(approvals)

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
  if (approvals && !approvalError) {
    badges.intercept = { count: approvals, urgent: true, description: `${approvals} awaiting approval`, arriving }
  }
  return badges
}
