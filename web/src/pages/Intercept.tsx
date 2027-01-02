import { Fragment, useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ListChecks, Pencil, Plus, ShieldCheck, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import {
  approvalPollInterval,
  createInterceptRule,
  decideApproval,
  deleteInterceptRule,
  getApprovals,
  getInterceptRules,
  updateInterceptRule,
  type Approval,
  type InterceptRule,
  type RuleAction,
  type RuleScope,
} from '../lib/api/intercept'
import { toneClasses, type Tone } from '../lib/status'
import { callSummary, inOrder, visibleText } from '../lib/call-text'
import { truncate } from '../lib/format'
import { cn } from '../lib/utils'
import { ApprovalRequest, ScrollToRead } from '../components/chat/ApprovalRequest'
import { ApprovalTimeLeft } from '../components/chat/ApprovalTimeLeft'
import { EmptyState, ErrorNotice } from '../components/DataStates'
import { Page, PageHeader } from '../components/layout/PageHeader'
import { ScrollTable } from '../components/ScrollTable'
import { TableSkeleton } from '../components/skeletons/TableSkeleton'
import { TimeAgo } from '../components/TimeAgo'
import { ApprovalFiles } from '../components/ApprovalFiles'
import { StatusBadge } from '../components/StatusBadge'
import { Button } from '../components/ui/button'
import { Input } from '../components/ui/input'
import { Label } from '../components/ui/label'
import { SelectRoot, SelectTrigger, SelectContent, SelectItem, SelectValue } from '../components/ui/select'
import { Switch } from '../components/ui/switch'
import { Textarea } from '../components/ui/textarea'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../components/ui/tabs'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/table'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '../components/ui/dialog'
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '../components/ui/alert-dialog'

const actionTone: Record<RuleAction, Tone> = { allow: 'green', ask: 'amber', deny: 'red' }

function ActionBadge({ action }: { action: RuleAction }) {
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap',
        toneClasses[actionTone[action]],
      )}
    >
      {action}
    </span>
  )
}

function RuleDialog({
  open,
  rule,
  onOpenChange,
}: {
  open: boolean
  rule: InterceptRule | null
  onOpenChange: (open: boolean) => void
}) {
  const queryClient = useQueryClient()
  const [pattern, setPattern] = useState('')
  const [scope, setScope] = useState<RuleScope>('tool_name')
  const [action, setAction] = useState<RuleAction>('ask')
  const [description, setDescription] = useState('')

  useEffect(() => {
    if (!open) return
    setPattern(rule?.pattern ?? '')
    setScope(rule?.scope ?? 'tool_name')
    setAction(rule?.action ?? 'ask')
    setDescription(rule?.description ?? '')
  }, [open, rule])

  const save = useMutation({
    mutationFn: () => {
      const input = { pattern: pattern.trim(), scope, action, description }
      return rule ? updateInterceptRule(rule.id, input) : createInterceptRule(input)
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['intercept-rules'] })
      toast.success(rule ? 'Rule saved' : 'Rule created')
      onOpenChange(false)
    },
    onError: (err: Error) => toast.error(err.message),
  })

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{rule ? 'Edit rule' : 'New rule'}</DialogTitle>
          <DialogDescription>
            Rules are evaluated top to bottom. The first matching rule decides the outcome.
          </DialogDescription>
        </DialogHeader>
        <form
          id="rule-form"
          className="space-y-4"
          onSubmit={e => {
            e.preventDefault()
            save.mutate()
          }}
        >
          <div className="space-y-1.5">
            <Label htmlFor="rule-pattern">Pattern</Label>
            <Input
              id="rule-pattern"
              value={pattern}
              onChange={e => setPattern(e.target.value)}
              className="font-mono"
              placeholder={scope === 'risk' ? 'high' : scope === 'signal' ? 'deserialization,pip-index' : scope === 'input' ? 'rm -rf' : 'Bash or mcp__artex__*'}
              required
            />
            <p className="text-xs text-muted-foreground">
              {scope === 'risk'
                ? 'low, medium or high: matches shell commands at that risk or above.'
                : scope === 'signal'
                  ? 'Risk signal names, comma-separated: matches shell commands that trip any of them.'
                  : scope === 'input'
                    ? 'Text a shell command contains, or any other tool\'s JSON input or a decoded string in it, so a quote or backslash matches as typed.'
                    : 'Exact tool name or glob.'}
            </p>
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <Label htmlFor="rule-scope">Scope</Label>
              <SelectRoot value={scope} onValueChange={v => setScope(v as RuleScope)}>
                <SelectTrigger id="rule-scope">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="tool_name">tool_name</SelectItem>
                  <SelectItem value="input">input</SelectItem>
                  <SelectItem value="risk">risk</SelectItem>
                  <SelectItem value="signal">signal</SelectItem>
                </SelectContent>
              </SelectRoot>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="rule-action">Action</Label>
              <SelectRoot value={action} onValueChange={v => setAction(v as RuleAction)}>
                <SelectTrigger id="rule-action">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="allow">allow</SelectItem>
                  <SelectItem value="ask">ask</SelectItem>
                  <SelectItem value="deny">deny</SelectItem>
                </SelectContent>
              </SelectRoot>
            </div>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="rule-description">Description</Label>
            <Textarea
              id="rule-description"
              value={description}
              onChange={e => setDescription(e.target.value)}
              rows={2}
            />
          </div>
        </form>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button type="submit" form="rule-form" disabled={save.isPending || !pattern.trim()}>
            {save.isPending ? 'Saving...' : 'Save'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function RulesTab() {
  const queryClient = useQueryClient()
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['intercept-rules'], queryFn: getInterceptRules })
  const [editing, setEditing] = useState<InterceptRule | null>(null)
  const [dialogOpen, setDialogOpen] = useState(false)
  const [deleting, setDeleting] = useState<InterceptRule | null>(null)

  const refresh = () => queryClient.invalidateQueries({ queryKey: ['intercept-rules'] })
  const onError = (err: Error) => toast.error(err.message)

  const toggle = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => updateInterceptRule(id, { enabled }),
    onSuccess: refresh,
    onError,
  })
  const remove = useMutation({
    mutationFn: (id: string) => deleteInterceptRule(id),
    onSuccess: () => {
      setDeleting(null)
      refresh()
      toast.success('Rule deleted')
    },
    onError,
  })

  const openRule = (rule: InterceptRule | null) => {
    setEditing(rule)
    setDialogOpen(true)
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-4">
        <p className="text-sm text-muted-foreground">
          Rules are evaluated top to bottom; the first enabled match wins.
        </p>
        <Button onClick={() => openRule(null)}>
          <Plus /> New rule
        </Button>
      </div>

      {error && <ErrorNotice what="rules" error={error} stale={!!data} onRetry={() => refetch()} />}

      {isLoading && <TableSkeleton label="Loading rules" columns={4} rows={4} />}

      {data && data.length === 0 && (
        <EmptyState
          icon={ListChecks}
          title="No rules yet"
          description="Without rules, no tool call is held for approval or denied here."
          className="border"
        />
      )}

      {data && data.length > 0 && (
        <ScrollTable>
          <Table className="text-xs">
            <TableHeader>
              <TableRow>
                <TableHead className="hidden w-8 pl-3 sm:table-cell">#</TableHead>
                <TableHead className="max-sm:pl-3">Action</TableHead>
                <TableHead>Rule</TableHead>
                <TableHead className="hidden sm:table-cell">Scope</TableHead>
                <TableHead>Enabled</TableHead>
                <TableHead><span className="sr-only">Edit or delete</span></TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.map((rule, i) => (
                <TableRow key={rule.id} className={cn(!rule.enabled && 'text-muted-foreground')}>
                  <TableCell className="hidden pl-3 text-muted-foreground sm:table-cell">{i + 1}</TableCell>
                  <TableCell className={cn('max-sm:pl-3', !rule.enabled && 'opacity-60')}>
                    <ActionBadge action={rule.action} />
                  </TableCell>
                  <TableCell className="w-full min-w-28 whitespace-normal">
                    <span className="font-mono [overflow-wrap:anywhere]">{rule.pattern}</span>
                    <span className="block text-muted-foreground sm:hidden">{rule.scope}</span>
                    {rule.description && <span className="block text-muted-foreground">{rule.description}</span>}
                  </TableCell>
                  <TableCell className="hidden text-muted-foreground sm:table-cell">{rule.scope}</TableCell>
                  <TableCell>
                    <Switch
                      size="sm"
                      checked={rule.enabled}
                      aria-label={`Enable rule ${rule.pattern}`}
                      onCheckedChange={enabled => toggle.mutate({ id: rule.id, enabled })}
                    />
                  </TableCell>
                  <TableCell className="pr-3">
                    <div className="flex justify-end gap-1 max-sm:flex-col">
                      <Button variant="ghost" size="icon-sm" aria-label="Edit rule" onClick={() => openRule(rule)}>
                        <Pencil />
                      </Button>
                      <Button variant="ghost" size="icon-sm" aria-label="Delete rule" onClick={() => setDeleting(rule)}>
                        <Trash2 />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </ScrollTable>
      )}

      <RuleDialog open={dialogOpen} rule={editing} onOpenChange={setDialogOpen} />

      <AlertDialog open={!!deleting} onOpenChange={open => !open && setDeleting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete rule {deleting?.pattern}?</AlertDialogTitle>
            <AlertDialogDescription>This removes the rule permanently.</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={() => deleting && remove.mutate(deleting.id)}>
              Delete
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

type ApprovalFilter = 'all' | 'pending' | 'decided'

function ApprovalRow({
  approval,
  onOpen,
  onDeny,
  busy,
}: {
  approval: Approval
  onOpen: () => void
  onDeny: () => void
  busy: boolean
}) {
  const pending = approval.status === 'pending'
  return (
    <TableRow className={cn(!pending && 'opacity-70', (approval.files || (pending && approval.files_unread)) && 'border-b-0')}>
      <TableCell className="pl-3 font-mono">{approval.tool_name}</TableCell>
      <TableCell className="hidden md:table-cell">
        {approval.conversation_id ? (
          <Link
            to={`/chat?c=${encodeURIComponent(approval.conversation_id)}`}
            className="font-mono text-primary hover:underline"
          >
            {truncate(approval.conversation_id, 12)}
          </Link>
        ) : (
          <span className="text-muted-foreground">-</span>
        )}
      </TableCell>
      <TableCell className="w-full max-w-0 min-w-32 text-muted-foreground">
        <button type="button" onClick={onOpen} aria-label={`Show all of this ${approval.tool_name} call`} className="block w-full truncate text-left hover:text-foreground hover:underline">
        {approval.risk && approval.risk.level !== 'low' && (
          <span
            className={cn('mr-1.5 font-sans text-xs font-medium', approval.risk.level === 'high' ? 'text-rose-700 dark:text-rose-400' : 'text-amber-700 dark:text-amber-400')}
            title={visibleText(approval.risk.reasons?.join('; ') ?? '')}
          >
            {approval.risk.level} risk
          </span>
        )}
          <span className={cn('font-mono', inOrder)}>{callSummary(approval.tool_name, approval.tool_input)}</span>
        </button>
      </TableCell>
      <TableCell className="hidden text-muted-foreground sm:table-cell"><TimeAgo ts={approval.created_at} /></TableCell>
      <TableCell className="pr-3">
        {pending ? (
          <div className="flex items-center justify-end gap-1.5 max-sm:flex-col max-sm:items-stretch">
            {approval.deadline !== undefined && (
              <span className="mr-1.5 text-muted-foreground max-sm:mr-0 max-sm:text-right">
                <ApprovalTimeLeft deadline={approval.deadline} toolName={approval.tool_name} />
              </span>
            )}
            <Button
              size="sm"
              disabled={busy}
              className="bg-emerald-700 text-white hover:bg-emerald-700/90"
              onClick={onOpen}
            >
              Approve...
            </Button>
            <Button size="sm" variant="destructive" disabled={busy} onClick={onDeny}>
              Deny
            </Button>
          </div>
        ) : (
          <div className="flex justify-end">
            <StatusBadge domain="approval" value={approval.status} />
          </div>
        )}
      </TableCell>
    </TableRow>
  )
}

function ApprovalsTab() {
  const queryClient = useQueryClient()
  const [filter, setFilter] = useState<ApprovalFilter>('all')
  const [opened, setOpened] = useState<{ id: string; pending: boolean } | null>(null)
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['approvals'],
    queryFn: () => getApprovals(),
    refetchInterval: q => approvalPollInterval(q.state.data, 5000),
  })

  const decide = useMutation({
    mutationFn: ({ id, action }: { id: string; action: 'approve' | 'deny' }) => decideApproval(id, action),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['approvals'] }),
    onError: (err: Error) => {
      toast.error(err.message)
      queryClient.invalidateQueries({ queryKey: ['approvals'] })
    },
  })

  const byNewest = (a: Approval, b: Approval) => b.created_at.localeCompare(a.created_at)
  const pending = (data ?? []).filter(a => a.status === 'pending').sort(byNewest)
  const decided = (data ?? []).filter(a => a.status !== 'pending').sort(byNewest)
  // A call that stops waiting while it is open closes, so nothing says it can still be approved.
  const shown = opened && (opened.pending ? pending : decided).find(a => a.id === opened.id)
  const high = shown?.risk?.level === 'high'
  const rows = filter === 'pending' ? pending : filter === 'decided' ? decided : [...pending, ...decided]

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-4">
        <p className="text-sm text-muted-foreground">
          {pending.length} pending, {decided.length} decided.
        </p>
        <SelectRoot value={filter} onValueChange={v => setFilter(v as ApprovalFilter)}>
          <SelectTrigger aria-label="Filter approvals" className="w-32">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All</SelectItem>
            <SelectItem value="pending">Pending</SelectItem>
            <SelectItem value="decided">Decided</SelectItem>
          </SelectContent>
        </SelectRoot>
      </div>

      {error && <ErrorNotice what="approvals" error={error} stale={!!data} onRetry={() => refetch()} />}

      {isLoading && <TableSkeleton label="Loading approvals" columns={4} rows={3} />}

      {data && rows.length === 0 && (
        <EmptyState
          icon={ShieldCheck}
          title={filter === 'all' ? 'No approvals yet' : filter === 'pending' ? 'Nothing is waiting for approval' : 'No decisions yet'}
          description="Tool calls that match an ask rule wait here until you approve or deny them."
          className="border"
        />
      )}

      {rows.length > 0 && (
        <ScrollTable>
          <Table className="text-xs">
            <TableHeader>
              <TableRow>
                <TableHead className="pl-3">Tool</TableHead>
                <TableHead className="hidden md:table-cell">Conversation</TableHead>
                <TableHead>Input</TableHead>
                <TableHead className="hidden sm:table-cell">Created</TableHead>
                <TableHead className="pr-3 text-right">Decision</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map(a => (
                <Fragment key={a.id}>
                  <ApprovalRow
                    approval={a}
                    busy={decide.isPending}
                    onOpen={() => setOpened({ id: a.id, pending: a.status === 'pending' })}
                    onDeny={() => decide.mutate({ id: a.id, action: 'deny' })}
                  />
                  {(a.files || (a.status === 'pending' && a.files_unread)) && (
                    <TableRow className={cn(a.status !== 'pending' && 'opacity-70')}>
                      <TableCell colSpan={5} className="px-3 pt-0">
                        <ApprovalFiles id={a.id} files={a.files} notes={a.files_notes} unread={a.files_unread} sameName={a.files_same_name} pending={a.status === 'pending'} />
                      </TableCell>
                    </TableRow>
                  )}
                </Fragment>
              ))}
            </TableBody>
          </Table>
        </ScrollTable>
      )}

      {shown && (
        <AlertDialog open onOpenChange={open => !open && setOpened(null)}>
          <AlertDialogContent className="data-[size=default]:max-w-[calc(100vw-1.5rem)] data-[size=default]:sm:max-w-2xl">
            <AlertDialogHeader>
              <AlertDialogTitle>
                {!opened.pending ? `${shown.tool_name} call` : high ? `Run this high-risk ${shown.tool_name} call?` : `Approve this ${shown.tool_name} call?`}
              </AlertDialogTitle>
              <AlertDialogDescription className={inOrder}>
                {visibleText(shown.risk?.reasons?.join('; ') ?? '') || (opened.pending ? 'Claude waits for your decision.' : 'This call no longer waits for a decision.')}
              </AlertDialogDescription>
            </AlertDialogHeader>
            <ScrollToRead className="max-h-[60vh] space-y-2 text-sm">
              <ApprovalRequest toolName={shown.tool_name} input={shown.tool_input} dir={shown.dir} />
              <ApprovalFiles
                id={shown.id}
                files={shown.files}
                notes={shown.files_notes}
                unread={shown.files_unread}
                sameName={shown.files_same_name}
                pending={opened.pending}
              />
            </ScrollToRead>
            <AlertDialogFooter>
              <AlertDialogCancel>{opened.pending ? 'Go back' : 'Close'}</AlertDialogCancel>
              {opened.pending && (
                <AlertDialogAction
                  className={high ? 'bg-rose-700 text-white hover:bg-rose-800' : undefined}
                  onClick={() => decide.mutate({ id: shown.id, action: 'approve' })}
                >
                  {high ? 'Run this high-risk call' : 'Approve'}
                </AlertDialogAction>
              )}
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      )}
    </div>
  )
}

export default function Intercept() {
  const [params] = useSearchParams()
  const { data } = useQuery({
    queryKey: ['approvals'],
    queryFn: () => getApprovals(),
    refetchInterval: q => approvalPollInterval(q.state.data, 5000),
  })
  const pendingCount = (data ?? []).filter(a => a.status === 'pending').length

  return (
    <Page>
      <PageHeader title="Intercept" description="Control which tool calls chat subprocesses may make." />

      <Tabs defaultValue={params.get('tab') === 'approvals' ? 'approvals' : 'rules'}>
        <TabsList>
          <TabsTrigger value="rules">Rules</TabsTrigger>
          <TabsTrigger value="approvals">
            Approvals{pendingCount > 0 && <span className="ml-1.5 text-amber-700 dark:text-amber-400">{pendingCount}</span>}
          </TabsTrigger>
        </TabsList>
        <TabsContent value="rules" className="pt-2">
          <RulesTab />
        </TabsContent>
        <TabsContent value="approvals" className="pt-2">
          <ApprovalsTab />
        </TabsContent>
      </Tabs>
    </Page>
  )
}
