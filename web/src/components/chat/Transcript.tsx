import { type ReactNode, memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { ArrowDown, Bot, ChevronRight, Loader2, ShieldAlert, ShieldQuestion } from 'lucide-react'
import type { ChatEvent, ConversationStatus } from '../../lib/chat-types'
import { PENDING_SEQ } from '../../hooks/useConversationStream'
import { inOrder, visibleText } from '../../lib/call-text'
import { cn } from '../../lib/utils'
import { Button } from '../ui/button'
import { Skeleton } from '../ui/skeleton'
import { fallbackSummary, resetTime } from './HealthBar'
import { REFUSAL_CHOICES, REFUSAL_NEXT, accessProgram, refusalSummary } from './refusal'
import { ScrollArea } from '../ui/scroll-area'
import { MarkdownBody } from './MarkdownBody'
import { WrapupHoldCard } from './WrapupPrompt'
import { ApprovalCard, useApprovals } from './ApprovalCard'
import { CopyButton } from './CopyButton'
import { formatDuration, useElapsed } from './duration'
import { buildTranscript, heldCall } from './transcript-model'
import { Expandable, ResultBlock, ToolRenderer, type ToolState } from './tools'

const NEAR_BOTTOM = 48

// Rows drawn at first and per "Show earlier". Following a long run trims back to
// PAGE once TRIM_AT rows are drawn, which keeps each new event cheap.
const PAGE = 200
const TRIM_AT = 300

function OrphanResult({ event }: { event: ChatEvent }) {
  const content = event.text ?? ''
  const isError = event.is_error ?? false
  return (
    <Expandable
      header={
        <>
          <span className={cn('shrink-0', isError ? 'text-red-700 dark:text-red-400' : 'text-muted-foreground')}>
            {isError ? 'Tool error' : 'Tool result'}
          </span>
          <span className="min-w-0 truncate font-mono text-muted-foreground">{content.slice(0, 160)}</span>
        </>
      }
    >
      <ResultBlock content={content} isError={isError} />
    </Expandable>
  )
}

function Thinking({ text }: { text: string }) {
  return (
    <Expandable
      header={
        <span className="min-w-0 truncate text-muted-foreground">
          Thought <span className="italic opacity-80">{text.slice(0, 160)}</span>
        </span>
      }
      className="bg-transparent ring-0"
    >
      <p className="max-w-[80ch] text-xs leading-relaxed whitespace-pre-wrap text-muted-foreground">{text}</p>
    </Expandable>
  )
}

function Notice({ children }: { children: ReactNode }) {
  return (
    <div className="rounded-md border border-amber-500/20 bg-amber-500/10 px-3 py-1 text-xs text-amber-700 dark:text-amber-400">
      {children}
    </div>
  )
}

function clock(time: string) {
  return new Date(time).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })
}

function TurnEnd({ event }: { event: ChatEvent }) {
  const ms = event.usage?.duration_ms
  const outcome = event.stop_reason === 'refusal' ? 'Turn refused' : event.is_error ? 'Turn failed' : 'Turn finished'
  return (
    <div className="flex items-center gap-2 py-1 text-xs text-muted-foreground" title={new Date(event.time).toLocaleString()}>
      <span className="h-px flex-1 bg-border" />
      <span>
        {outcome} at {clock(event.time)}
        {ms ? `, took ${formatDuration(ms)}` : ''}
      </span>
      <span className="h-px flex-1 bg-border" />
    </div>
  )
}

function SinceLast({ time }: { time: string }) {
  const ms = useElapsed(time)
  return ms < 5000 ? null : (
    <span className="tabular-nums" aria-hidden>
      {formatDuration(ms)}
    </span>
  )
}

function WorkingIndicator({ last, running, approval }: { last?: ChatEvent; running: ChatEvent[]; approval: boolean }) {
  if (approval) {
    return (
      <div className="flex items-center gap-2 px-1 py-1 text-sm font-medium text-amber-700 dark:text-amber-400" role="status">
        <ShieldQuestion className="size-4" aria-hidden />
        Paused until you approve or deny the call above
      </div>
    )
  }
  let label = 'Thinking'
  if (running.length > 1) label = `Running ${running.length} tools`
  else if (running.length === 1) label = `Running ${running[0].tool_name?.replace(/^mcp__\w+?__/, '') ?? 'a tool'}`
  else if (last?.kind === 'tool_result') label = 'Reading the result'
  else if (last?.kind === 'text') label = 'Working'
  return (
    <div className="flex items-center gap-2 px-1 py-1 text-sm text-muted-foreground" role="status">
      <span className="flex items-center gap-1" aria-hidden>
        {[0, 150, 300].map(d => (
          <span key={d} className="size-1.5 animate-pulse rounded-full bg-sky-500" style={{ animationDelay: `${d}ms` }} />
        ))}
      </span>
      <span>{label}</span>
      {last && last.seq !== PENDING_SEQ && <SinceLast key={last.seq} time={last.time} />}
    </div>
  )
}

function SubagentGroup({
  parent,
  done,
  live,
  following,
  children,
}: {
  parent: ChatEvent
  done: boolean
  live: boolean
  following: React.RefObject<boolean>
  children: ReactNode[]
}) {
  const [open, setOpen] = useState(!done)
  useEffect(() => {
    // Collapsing would pull the text away from someone reading further up.
    if (done && following.current) setOpen(false)
  }, [done, following])
  const type = typeof parent.input?.subagent_type === 'string' ? parent.input.subagent_type : 'subagent'
  const description = typeof parent.input?.description === 'string' ? parent.input.description : ''
  return (
    <div className="ml-3 border-l-2 border-violet-500/30 pl-2" data-testid="subagent-group">
      <button
        type="button"
        onClick={() => setOpen(v => !v)}
        aria-expanded={open}
        className="flex w-full min-w-0 items-center gap-1.5 rounded-md px-1 py-1 text-left text-xs text-muted-foreground transition-colors outline-none hover:bg-muted/60 focus-visible:ring-2 focus-visible:ring-ring pointer-coarse:py-2.5"
      >
        <ChevronRight className={cn('size-3 shrink-0 transition-transform duration-150', open && 'rotate-90')} />
        <Bot className="size-3 shrink-0 text-violet-700 dark:text-violet-400" />
        <span className="shrink-0 font-medium text-violet-700 dark:text-violet-400">{visibleText(type)}</span>
        <span className={cn('min-w-0 flex-1 truncate', inOrder)}>{visibleText(description)}</span>
        {live && <Loader2 className="size-3 shrink-0 animate-spin" aria-label="Running" />}
        <span className="shrink-0">{children.length} {children.length === 1 ? 'step' : 'steps'}</span>
      </button>
      {open && <div className="space-y-2 py-1 pl-1">{children}</div>}
    </div>
  )
}

interface EventRowProps {
  event: ChatEvent
  result?: ChatEvent
  toolState?: ToolState
  holdActive: boolean
  conversationId?: string
}

const EventRow = memo(function EventRow({ event, result, toolState, holdActive, conversationId }: EventRowProps) {
  if (event.kind === 'user') {
    const sending = event.seq === PENDING_SEQ
    return (
      <div className="flex flex-col items-end gap-0.5 pt-1">
        <div
          className={cn(
            'max-w-[85%] rounded-2xl rounded-br-md bg-primary px-3 py-2 text-sm whitespace-pre-wrap break-words text-primary-foreground transition-opacity duration-200',
            sending && 'opacity-60',
          )}
        >
          {event.text}
        </div>
        <span className="px-1 text-xs text-muted-foreground" title={new Date(event.time).toLocaleString()}>
          {sending ? 'Sending...' : clock(event.time)}
        </span>
      </div>
    )
  }
  if (event.kind === 'text') {
    return (
      <div className="group/message flex gap-2">
        <div className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full bg-primary/10 text-primary">
          <Bot className="size-3.5" />
        </div>
        <MarkdownBody text={event.text ?? ''} className="flex-1" />
        <CopyButton
          text={event.text ?? ''}
          label="Copy message"
          className="opacity-0 transition-opacity group-hover/message:opacity-100 focus-visible:opacity-100 pointer-coarse:hidden"
        />
      </div>
    )
  }
  if (event.kind === 'thinking') return <Thinking text={event.text ?? ''} />
  if (event.kind === 'tool_use' && toolState) return <ToolRenderer event={event} result={result} state={toolState} />
  if (event.kind === 'tool_result') return <OrphanResult event={event} />
  if (event.kind === 'result') return <TurnEnd event={event} />
  if (event.kind === 'api_retry') {
    return <Notice>{[event.text, event.api_error, event.api_error_status].filter(Boolean).join(' · ')}</Notice>
  }
  if (event.kind === 'rate_limit' && event.rate_limit) {
    const rl = event.rate_limit
    const at = resetTime(rl.resets_at)
    const label = rl.status === 'rejected' ? 'Usage limit reached' : 'Approaching usage limit'
    return <Notice>{[label, rl.rate_limit_type, at && `resets ${at}`].filter(Boolean).join(' · ')}</Notice>
  }
  if (event.kind === 'notice') return <Notice>{event.text}</Notice>
  if (event.kind === 'model_fallback' && event.fallback) {
    return (
      <Notice>
        <p className="font-medium">{fallbackSummary(event.fallback)}</p>
        {event.text && <p className="mt-0.5 whitespace-pre-wrap">{event.text}</p>}
      </Notice>
    )
  }
  if (event.kind === 'refusal' && event.refusal) {
    const program = accessProgram(event.refusal.category)
    return (
      <Notice>
        <p className="font-medium">{refusalSummary(event.refusal.category, event.refusal.model)}</p>
        {event.text && <p className="mt-0.5 whitespace-pre-wrap">{event.text}</p>}
        <p className="mt-0.5">{REFUSAL_NEXT}</p>
        <ul className="list-disc pl-4">
          {REFUSAL_CHOICES.map(c => (
            <li key={c}>{c}</li>
          ))}
          {program && (
            <li>
              <a href={program.url} target="_blank" rel="noreferrer" className="underline underline-offset-4">
                {program.label}
              </a>
            </li>
          )}
        </ul>
      </Notice>
    )
  }
  if (event.kind === 'approval' && event.approval) return <ApprovalCard approval={event.approval} time={event.time} />
  if (event.kind === 'wrapup_hold' && event.wrapup) return <WrapupHoldCard hold={event.wrapup} active={holdActive} conversationId={conversationId} />
  if (event.kind === 'error') {
    return (
      <div role="alert" className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm break-words whitespace-pre-wrap text-red-700 dark:text-red-400">
        {event.text}
      </div>
    )
  }
  return null
})

function EmptyTranscript({ loading }: { loading?: boolean }) {
  if (loading) {
    return (
      <div className="animate-in fade-in fill-mode-both space-y-3 p-3 delay-200" role="status" aria-label="Loading messages">
        <Skeleton className="ml-auto h-9 w-1/2 rounded-2xl" />
        <Skeleton className="h-7 w-full" />
        <Skeleton className="h-7 w-full" />
        <Skeleton className="h-16 w-3/4" />
      </div>
    )
  }
  // Without a loading flag, hold back long enough for messages to arrive first.
  return (
    <div
      className={cn(
        'flex h-full flex-col items-center justify-center gap-1 p-6 text-center animate-in fade-in fill-mode-both',
        loading === undefined && 'delay-700',
      )}
    >
      <p className="text-sm font-medium">No messages yet</p>
      <p className="max-w-sm text-xs text-muted-foreground">
        Say what to work on below. Type @ to mention a finding or an asset.
      </p>
    </div>
  )
}

export function Transcript({
  conversationId,
  events,
  status,
  loading,
}: {
  conversationId?: string
  events: ChatEvent[]
  status?: ConversationStatus | null
  loading?: boolean
}) {
  const rootRef = useRef<HTMLDivElement | null>(null)
  const contentRef = useRef<HTMLDivElement | null>(null)
  const viewportRef = useRef<HTMLDivElement | null>(null)
  const followingRef = useRef(true)
  const last = useRef({ top: 0, height: 0 })
  const [following, setFollowing] = useState(true)
  const [approvalHidden, setApprovalHidden] = useState(false)
  // Newest event at the first load, and when the operator scrolled away.
  const [historySeq, setHistorySeq] = useState<number | null>(null)
  const [seenSeq, setSeenSeq] = useState(0)

  const { rows, results, subagentRows, abandoned, withdrawn, lastHold } = useMemo(() => buildTranscript(events), [events])

  const newest = events.at(-1)
  if (historySeq === null && newest) setHistorySeq(newest.seq === PENDING_SEQ ? 0 : newest.seq)

  const [firstRow, setFirstRow] = useState(0)
  const heightBelowRef = useRef<number | null>(null)
  if (following && rows.length - firstRow > TRIM_AT) setFirstRow(rows.length - PAGE)

  const live = status == null || status === 'running'
  const requests = useMemo(() => events.filter(e => e.kind === 'approval' && e.approval), [events])
  const { data: approvals } = useApprovals(requests.length > 0)
  const waiting = live ? requests.findLast(e => approvals?.some(a => a.id === e.approval?.id && a.status === 'pending')) : undefined
  const waitingCall = useMemo(() => waiting && heldCall(events, waiting, results), [events, waiting, results])

  const toolState = (e: ChatEvent): ToolState | undefined => {
    if (e.kind !== 'tool_use' || !e.tool_id) return undefined
    const result = results.get(e.tool_id)
    if (result) return result.is_error ? 'failed' : 'done'
    if (!live || abandoned.has(e.tool_id)) return 'stopped'
    return e.tool_id === waitingCall ? 'waiting' : 'running'
  }

  const renderRow = (e: ChatEvent): ReactNode => {
    const group = e.kind === 'tool_use' && e.tool_id ? subagentRows.get(e.tool_id) : undefined
    const state = toolState(e)
    const replaced = e.message_id !== undefined && withdrawn.has(e.message_id)
    return (
      <div
        key={e.seq}
        data-approval={e.seq === waiting?.seq ? '' : undefined}
        className={cn(
          group && 'space-y-1',
          replaced && 'opacity-60',
          historySeq !== null && e.seq > historySeq && 'animate-in fade-in slide-in-from-bottom-1 duration-200 ease-out',
        )}
      >
        {e.parent_tool_use_id && !subagentRows.has(e.parent_tool_use_id) && (
          <div className="mb-0.5 flex items-center gap-1 text-xs text-violet-700 dark:text-violet-400">
            <Bot className="size-3" />
            Subagent
          </div>
        )}
        {replaced && (
          <p className="mb-0.5 text-xs text-muted-foreground" title="A tool call in it may have run.">
            Withdrawn: Claude Code replaced this message with a later one
          </p>
        )}
        <EventRow
          event={e}
          result={e.kind === 'tool_use' && e.tool_id ? results.get(e.tool_id) : undefined}
          toolState={state}
          holdActive={status === 'held' && e.seq === lastHold}
          conversationId={conversationId}
        />
        {group && (
          <SubagentGroup
            parent={e}
            done={e.tool_id !== undefined && results.has(e.tool_id)}
            live={state === 'running' && status === 'running'}
            following={followingRef}
          >
            {group.map(renderRow)}
          </SubagentGroup>
        )}
      </div>
    )
  }

  const follow = useCallback((on: boolean) => {
    followingRef.current = on
    setFollowing(on)
  }, [])

  const scrollToBottom = useCallback(() => {
    const v = viewportRef.current
    if (v) v.scrollTop = v.scrollHeight
  }, [])

  const measure = useCallback(() => {
    const v = viewportRef.current
    if (!v) return
    const actions = v.querySelector('[data-approval] [data-approval-actions]')
    if (!actions) return setApprovalHidden(false)
    const box = actions.getBoundingClientRect()
    const view = v.getBoundingClientRect()
    setApprovalHidden(box.top < view.top || box.bottom > view.bottom)
  }, [])

  useEffect(() => {
    const viewport = rootRef.current?.querySelector<HTMLDivElement>('[data-slot="scroll-area-viewport"]') ?? null
    viewportRef.current = viewport
    if (!viewport || !contentRef.current) return
    const onScroll = () => {
      const { scrollTop: top, scrollHeight: height, clientHeight } = viewport
      const distance = height - top - clientHeight
      const shrank = height < last.current.height
      const up = top < last.current.top - 1
      last.current = { top, height }
      if (up && !shrank && distance > 1) follow(false)
      else if (distance < NEAR_BOTTOM) follow(true)
      measure()
    }
    // Catches growth that no event causes: a late font, a wrapping composer.
    const resized = new ResizeObserver(() => {
      if (followingRef.current) scrollToBottom()
      measure()
    })
    resized.observe(viewport)
    resized.observe(contentRef.current)
    viewport.addEventListener('scroll', onScroll, { passive: true })
    return () => {
      resized.disconnect()
      viewport.removeEventListener('scroll', onScroll)
    }
  }, [follow, measure, scrollToBottom])

  // Sending a message is a request to see what comes back.
  const sending = newest?.seq === PENDING_SEQ
  useLayoutEffect(() => {
    if (sending) follow(true)
  }, [sending, follow])

  function showEarlier() {
    const v = viewportRef.current
    if (v) heightBelowRef.current = v.scrollHeight - v.scrollTop
    follow(false)
    setFirstRow(n => Math.max(0, n - PAGE))
  }

  useLayoutEffect(() => {
    const v = viewportRef.current
    if (v && heightBelowRef.current !== null) v.scrollTop = v.scrollHeight - heightBelowRef.current
    heightBelowRef.current = null
  }, [firstRow])

  useLayoutEffect(() => {
    if (followingRef.current) scrollToBottom()
    measure()
  }, [rows, status, waiting, scrollToBottom, measure])

  const newestSeq = sending ? (events.at(-2)?.seq ?? 0) : (newest?.seq ?? 0)
  if (following && seenSeq !== newestSeq) setSeenSeq(newestSeq)
  const unseen = following ? 0 : events.filter(e => e.seq > seenSeq && e.kind !== 'rate_limit').length

  // Opening a card near the bottom means reading it, so stop following if it
  // pushed the end out of view. This runs before the ResizeObserver does.
  function onContentClick() {
    requestAnimationFrame(() => {
      const v = viewportRef.current
      if (v && v.scrollHeight - v.scrollTop - v.clientHeight >= NEAR_BOTTOM) follow(false)
    })
  }

  function jumpToLatest() {
    const v = viewportRef.current
    if (!v) return
    const near = v.scrollHeight - v.scrollTop - v.clientHeight < v.clientHeight * 2
    const still = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    follow(true)
    v.scrollTo({ top: v.scrollHeight, behavior: near && !still ? 'smooth' : 'instant' })
  }

  function showApproval() {
    const v = viewportRef.current
    const actions = v?.querySelector('[data-approval] [data-approval-actions]')
    if (!v || !actions) return
    follow(false)
    // Not scrollIntoView, which would scroll the page around the transcript too.
    v.scrollTop += actions.getBoundingClientRect().bottom - v.getBoundingClientRect().bottom + NEAR_BOTTOM
  }

  const empty = events.length === 0 && status !== 'running'

  return (
    <div ref={rootRef} className="relative min-h-0 flex-1">
      <ScrollArea className={cn('h-full', empty && '[&_[data-slot=scroll-area-viewport]>div]:h-full')}>
        {empty && <EmptyTranscript loading={loading} />}
        <div ref={contentRef} className={cn('space-y-2 p-3', empty && 'hidden')} onClick={onContentClick}>
          {firstRow > 0 && (
            <div className="flex justify-center">
              <Button size="sm" variant="ghost" className="text-muted-foreground pointer-coarse:h-10" onClick={showEarlier}>
                Show {Math.min(PAGE, firstRow)} earlier ({firstRow.toLocaleString()} hidden)
              </Button>
            </div>
          )}
          {rows.slice(firstRow).map(renderRow)}
          {status === 'running' && (
            <WorkingIndicator last={newest} running={rows.filter(e => toolState(e) === 'running')} approval={waiting !== undefined} />
          )}
        </div>
      </ScrollArea>
      {waiting && approvalHidden ? (
        <Button
          className="absolute bottom-3 left-1/2 h-9 -translate-x-1/2 animate-in bg-amber-500 text-black shadow-lg duration-150 fade-in hover:bg-amber-400 pointer-coarse:h-10"
          onClick={showApproval}
        >
          <ShieldAlert />
          Approval needed: {waiting.approval?.tool_name}
        </Button>
      ) : (
        !following && (
          <Button
            size="sm"
            variant="secondary"
            className="absolute bottom-3 left-1/2 -translate-x-1/2 animate-in rounded-full border-border shadow-md duration-150 fade-in pointer-coarse:h-10 pointer-coarse:px-4"
            onClick={jumpToLatest}
          >
            <ArrowDown />
            Jump to latest
            {unseen > 0 && (
              <span className="rounded-full bg-sky-700 px-1.5 text-xs text-white tabular-nums">{unseen} new</span>
            )}
          </Button>
        )
      )}
    </div>
  )
}
