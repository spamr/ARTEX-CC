import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react'
import { toast } from 'sonner'
import type { ChatApproval } from '../../lib/chat-types'
import { approvalPollInterval, decideApproval, getApprovals, type Approval } from '../../lib/api/intercept'
import { inOrder, visibleText } from '../../lib/call-text'
import { cn } from '../../lib/utils'
import { Button } from '../ui/button'
import { ApprovalFiles } from '../ApprovalFiles'
import { StatusBadge } from '../StatusBadge'
import { ApprovalRequest } from './ApprovalRequest'
import { ApprovalTimeLeft } from './ApprovalTimeLeft'
import { formatDuration, useElapsed } from './duration'

const approvalsKey = ['approvals']
const TOUCH = 'pointer-coarse:h-10 pointer-coarse:px-4'

function outcome(approval: Approval | undefined) {
  switch (approval?.status) {
    case 'approved':
      return 'This call was allowed to run.'
    case 'denied':
      return 'This call did not run.'
    case 'expired':
      if (approval.decided_by === 'timeout') return 'Nobody decided in time, so this call did not run.'
      if (approval.decided_by === 'stopped') return 'The conversation was stopped while this call waited, so it did not run.'
      return 'ARTEX stopped waiting for a decision, for example because it restarted, so this call did not run.'
    case 'changed':
      return 'You approved this call, but a file it uses had changed since it was made, so it did not run.'
    case 'unchecked':
      return 'You approved this call, but ARTEX could not read its files again, so it did not run.'
    default:
      return 'ARTEX lost track of this request, so check whether the call ran.'
  }
}

export function useApprovals(enabled: boolean) {
  return useQuery({
    queryKey: approvalsKey,
    queryFn: () => getApprovals(),
    enabled,
    refetchInterval: q => (!q.state.data || q.state.data.some(a => a.status === 'pending') ? approvalPollInterval(q.state.data, 3000) : false),
  })
}

function Waiting({ since }: { since: string }) {
  return <span className="tabular-nums">Waiting {formatDuration(Math.max(1000, useElapsed(since)))}</span>
}

export function ApprovalCard({ approval, time }: { approval: ChatApproval; time?: string }) {
  const qc = useQueryClient()
  const { data, isFetchedAfterMount } = useApprovals(true)
  const found = data?.find(a => a.id === approval.id)
  // A cached list can predate this request, so only a fresh one can say it is gone.
  const status = found?.status ?? (isFetchedAfterMount && data ? 'unknown' : 'pending')
  const pending = status === 'pending'

  // The card can land under a pointer that was about to click something else.
  const [settled, setSettled] = useState(false)
  useEffect(() => {
    const t = setTimeout(() => setSettled(true), 500)
    return () => clearTimeout(t)
  }, [])
  const [confirming, setConfirming] = useState(false)

  const decide = useMutation({
    mutationFn: (action: 'approve' | 'deny') => decideApproval(approval.id, action),
    onSuccess: decided =>
      qc.setQueryData<Approval[]>(approvalsKey, list => list?.map(a => (a.id === approval.id ? { ...a, status: decided.status } : a))),
    onError: (err: Error) => toast.error('Your decision was not recorded', { description: err.message }),
    onSettled: () => {
      setConfirming(false)
      return qc.invalidateQueries({ queryKey: approvalsKey })
    },
  })

  const risk = approval.risk
  const high = risk?.level === 'high'
  const Icon = !pending ? ShieldCheck : high ? ShieldAlert : ShieldQuestion
  const busy = !settled || decide.isPending

  return (
    <div
      className={cn(
        'space-y-2 rounded-lg border px-3 py-2.5 text-sm',
        !pending && 'border-border bg-muted/40',
        pending && !high && 'border-amber-500/60 bg-amber-500/10 ring-2 ring-amber-500/20',
        pending && high && 'border-rose-500/60 bg-rose-500/10 ring-2 ring-rose-500/20',
      )}
    >
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <Icon
          className={cn(
            'size-4 shrink-0',
            !pending ? 'text-muted-foreground' : high ? 'text-rose-700 dark:text-rose-400' : 'text-amber-700 dark:text-amber-400',
          )}
        />
        <div role={pending ? 'alert' : undefined} className="flex flex-wrap gap-x-2">
          <span className={cn('font-medium', !pending && 'text-muted-foreground')}>
            {pending ? `Approve this ${approval.tool_name} call?` : `${approval.tool_name} call needed approval`}
          </span>
          {risk && risk.level !== 'low' && (
            <span className={cn('font-medium', high ? 'text-rose-700 dark:text-rose-400' : 'text-amber-700 dark:text-amber-400')}>
              {risk.level} risk
            </span>
          )}
        </div>
        <span className="ml-auto text-xs text-muted-foreground">
          {!pending ? (
            <StatusBadge domain="approval" value={status} />
          ) : found?.deadline !== undefined ? (
            <ApprovalTimeLeft deadline={found.deadline} toolName={approval.tool_name} />
          ) : (
            time && <Waiting since={time} />
          )}
        </span>
      </div>

      <ApprovalRequest toolName={approval.tool_name} input={approval.input} dir={approval.dir} />
      <ApprovalFiles id={approval.id} files={approval.files} unread={approval.files_unread} notes={approval.files_notes} sameName={approval.files_same_name} pending={pending} />

      {pending ? (
        <>
          <div className="space-y-1 text-xs">
            {risk?.reasons && risk.reasons.length > 0 && (
              <ul className="list-disc space-y-0.5 pl-4">
                {risk.reasons.map(r => (
                  <li key={r} className={inOrder}>{visibleText(r)}</li>
                ))}
              </ul>
            )}
            <p>Asked by rule {approval.rule}. Claude waits for you, and the call is refused if nobody decides in time.</p>
          </div>
          <div className="flex flex-wrap gap-2" data-approval-actions>
            {confirming ? (
              <>
                {/* The way back comes first, so a double click on Approve cannot run the call. */}
                <Button key="back" size="sm" variant="outline" className={cn(TOUCH, 'min-w-24')} disabled={busy} onClick={() => setConfirming(false)}>
                  Go back
                </Button>
                <Button
                  key="run"
                  size="sm"
                  className={cn(TOUCH, 'bg-rose-700 text-white hover:bg-rose-800')}
                  disabled={busy}
                  onClick={() => decide.mutate('approve')}
                >
                  Run this high-risk call
                </Button>
              </>
            ) : (
              <>
                <Button
                  key="approve"
                  size="sm"
                  className={TOUCH}
                  disabled={busy}
                  onClick={() => (high ? setConfirming(true) : decide.mutate('approve'))}
                >
                  {high ? 'Approve...' : 'Approve'}
                </Button>
                <Button key="deny" size="sm" variant="outline" className={TOUCH} disabled={busy} onClick={() => decide.mutate('deny')}>
                  Deny
                </Button>
              </>
            )}
          </div>
        </>
      ) : (
        <p className="text-xs text-muted-foreground">{outcome(found)}</p>
      )}
    </div>
  )
}
