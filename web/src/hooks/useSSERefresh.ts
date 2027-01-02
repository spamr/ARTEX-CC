import { useQueryClient } from '@tanstack/react-query'
import { useCallback, useEffect, useRef } from 'react'
import { useNavigate } from 'react-router-dom'
import { useApprovalToast } from './useApprovalToast'
import { useSSE, type SSEEvent } from './useSSE'
import { toast } from 'sonner'
import { incrementUnread } from './useUnreadFindings'
import { conversationsKey } from './useConversations'
import type { ChangeUnownedAlert, ClaimsReleasedAlert, EngagementData } from '../lib/types'

function eventLabel(data: unknown): string | undefined {
  if (data && typeof data === 'object') {
    const d = data as Record<string, unknown>
    if (typeof d.name === 'string' && d.name) return d.name
    if (typeof d.label === 'string' && d.label) return d.label
    if (typeof d.title === 'string' && d.title) return d.title
  }
  return undefined
}

// The server coalesces bursts of changes into one event per type and reports
// how many changes it stands for.
function eventCount(data: unknown): number {
  if (data && typeof data === 'object') {
    const n = (data as Record<string, unknown>).count
    if (typeof n === 'number' && n > 0) return n
  }
  return 1
}

const findingKeys = ['findings', 'asset-findings', 'engagement', 'activity', 'coverage', 'search']
const assetKeys = ['assets', 'assets-distribution', 'assets-graph', 'engagement', 'activity', 'search']
const graphKeys = ['graph', 'hints', 'constraints', 'engagement', 'activity', 'coverage', 'coverage-gaps']
const storeKeys = ['engagement', 'activity', 'coverage', 'coverage-gaps', 'credentials', 'scope']
const wrapupKeys = ['wrapup', 'engagement']

const conversationKeys = [conversationsKey[0]]

export const invalidations: Record<string, readonly string[]> = {
  finding_added: findingKeys,
  findings_changed: findingKeys,
  asset_added: assetKeys,
  graph_changed: graphKeys,
  node_added: graphKeys,
  traffic_changed: ['traffic'],
  store_changed: storeKeys,
  wrapup_changed: wrapupKeys,
  refresh: [...new Set([...findingKeys, ...assetKeys, ...graphKeys, ...storeKeys, ...wrapupKeys])],
  conversation_created: conversationKeys,
  conversation_updated: conversationKeys,
  conversation_deleted: conversationKeys,
  conversation_status: conversationKeys,
  claims_released: graphKeys,
  change_unowned_over_threshold: ['engagement'],
  approval_requested: ['approvals'],
  approval_closed: ['approvals'],
}

const releaseReasons: Record<string, string> = {
  exited: 'its claude process exited',
  stuck: 'the conversation was stuck or hit its usage limit',
  refused: 'the model declined its request',
  session_ended: 'its MCP session ended',
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? '' : 's'}`
}

function claimsReleasedToast(a: ClaimsReleasedAlert) {
  return {
    title: `Released ${plural(a.count, 'intent claim')} held by ${a.holder}`,
    description: releaseReasons[a.reason] ?? a.reason,
    link: a.conversation_id ? `/chat?c=${encodeURIComponent(a.conversation_id)}` : '/graph',
  }
}

const unownedToastID = (changeID: number) => `unowned-change-${changeID}`

function changeUnownedToast(a: ChangeUnownedAlert) {
  return {
    title: `Change #${a.change_id} on ${a.target} is unowned`,
    description: `${a.resource} has had no live owner for over ${plural(a.threshold_minutes, 'minute')} and is not restored.`,
    link: a.intent_id ? `/graph?focus=${a.intent_id}` : '/',
  }
}

export function useSSERefresh(closeOverlays: () => void) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const showApprovalAgain = useApprovalToast(closeOverlays)
  const unownedToasts = useRef(new Set<number>())

  useEffect(
    () =>
      queryClient.getQueryCache().subscribe((e) => {
        if (e.type !== 'updated' || e.action.type !== 'success' || e.query.queryKey[0] !== 'engagement') return
        const over = new Set((e.query.state.data as EngagementData | undefined)?.unowned_target_changes?.over_threshold ?? [])
        for (const id of unownedToasts.current) {
          if (over.has(id)) continue
          toast.dismiss(unownedToastID(id))
          unownedToasts.current.delete(id)
        }
      }),
    [queryClient],
  )

  const handleEvent = useCallback(
    (event: SSEEvent) => {
      for (const key of invalidations[event.type] ?? []) {
        queryClient.invalidateQueries({ queryKey: [key] })
      }

      const label = eventLabel(event.data)
      const count = eventCount(event.data)
      switch (event.type) {
        case 'finding_added':
          for (let i = 0; i < count; i++) incrementUnread()
          if (count > 1) toast.warning(`${count} new findings`)
          else toast.warning(label ? `New finding: ${label}` : 'New finding discovered')
          break
        case 'asset_added':
          toast.info(label ? `New asset: ${label}` : 'New assets identified')
          break
        case 'node_added':
          toast.info(label ? `Graph updated: ${label}` : 'Graph updated')
          break
        case 'approval_requested':
          showApprovalAgain()
          break
        case 'claims_released': {
          const t = claimsReleasedToast(event.data as ClaimsReleasedAlert)
          toast.warning(t.title, {
            description: t.description,
            action: { label: 'View', onClick: () => navigate(t.link) },
          })
          break
        }
        case 'change_unowned_over_threshold': {
          const a = event.data as ChangeUnownedAlert
          const t = changeUnownedToast(a)
          toast.error(t.title, {
            id: unownedToastID(a.change_id),
            description: t.description,
            duration: Infinity,
            action: { label: 'View', onClick: () => navigate(t.link) },
          })
          unownedToasts.current.add(a.change_id)
          break
        }
      }
    },
    [queryClient, navigate, showApprovalAgain],
  )

  useSSE('/api/events', handleEvent)
}
