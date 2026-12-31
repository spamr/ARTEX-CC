import { useMemo, useState } from 'react'
import { Check, ChevronRight, CircleSlash, Loader2, ShieldQuestion, X } from 'lucide-react'
import type { ChatEvent } from '../../../lib/chat-types'
import { callSummary, inOrder, jsonText, MAX_SHOWN, visibleText } from '../../../lib/call-text'
import { formatBytes } from '../../../lib/format'
import { cn } from '../../../lib/utils'
import { CopyButton } from '../CopyButton'
import { formatDuration, useElapsed } from '../duration'

export type ToolState = 'running' | 'waiting' | 'stopped' | 'done' | 'failed'

export interface ToolCardProps {
  event: ChatEvent
  result?: ChatEvent
  state: ToolState
}

export function Expandable({
  header,
  summary,
  children,
  className,
}: {
  header: React.ReactNode
  summary?: React.ReactNode
  children: React.ReactNode
  className?: string
}) {
  const [open, setOpen] = useState(false)
  return (
    <div className={cn('min-w-0 rounded-lg bg-muted/40 ring-1 ring-foreground/10', className)}>
      <button
        type="button"
        onClick={() => setOpen(v => !v)}
        aria-expanded={open}
        className="block w-full min-w-0 rounded-lg px-2 py-1.5 text-left text-xs transition-colors outline-none hover:bg-muted/60 focus-visible:ring-2 focus-visible:ring-ring pointer-coarse:py-2.5"
      >
        <span className="flex min-w-0 items-center gap-1.5">
          <ChevronRight className={cn('size-3 shrink-0 text-muted-foreground transition-transform duration-150', open && 'rotate-90')} />
          {header}
        </span>
        {!open && summary}
      </button>
      {open && (
        <div className="border-t border-border px-2 py-2">
          <div className="animate-in fade-in slide-in-from-top-1 duration-150">{children}</div>
        </div>
      )}
    </div>
  )
}

function pretty(text: string) {
  if (!/^\s*[{[]/.test(text)) return text
  try {
    return jsonText(JSON.parse(text))
  } catch {
    return text
  }
}

// call marks text the agent wrote for a call, which is drawn so that it
// reads as what runs.
export function TextBlock({ label, text, call, className }: { label: string; text: string; call?: boolean; className?: string }) {
  const [all, setAll] = useState(false)
  const clipped = !all && text.length > MAX_SHOWN
  const cut = clipped ? text.slice(0, MAX_SHOWN) : text
  const shown = useMemo(() => (call ? visibleText(cut) : cut), [call, cut])
  const lines = useMemo(() => text.trimEnd().split('\n').length, [text])
  return (
    <div className={cn('rounded-md border border-border bg-background/60', className)}>
      <div className="flex min-h-7 items-center gap-1.5 pr-0.5 pl-2 text-xs text-muted-foreground">
        <span className="flex-1">
          {label}
          {lines > 1 && ` · ${lines.toLocaleString()} lines`}
        </span>
        {text && <CopyButton text={text} label={`Copy ${label.toLowerCase()}`} />}
      </div>
      <pre className={cn('max-h-80 overflow-auto px-2 pb-1.5 font-mono text-xs whitespace-pre-wrap break-all', call && inOrder)}>
        {shown || <span className="text-muted-foreground">(no output)</span>}
      </pre>
      {clipped && (
        <button
          type="button"
          onClick={() => setAll(true)}
          className="w-full rounded-b-md border-t border-border px-2 py-1.5 text-left text-xs text-muted-foreground outline-none hover:bg-muted/60 hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring"
        >
          Showing the first {formatBytes(MAX_SHOWN)}. Show all {formatBytes(text.length)}
        </button>
      )}
    </div>
  )
}

// The Commands page still passes preview, which is always the whole content.
export function ResultBlock({ content, isError }: { content: string; isError: boolean }) {
  const text = useMemo(() => pretty(content), [content])
  return (
    <TextBlock
      label={isError ? 'Error' : 'Result'}
      text={text}
      className={isError ? 'border-destructive/40 bg-destructive/5' : undefined}
    />
  )
}

function Elapsed({ since }: { since: string }) {
  const ms = useElapsed(since)
  return ms < 2000 ? null : <span className="tabular-nums">{formatDuration(ms)}</span>
}

export function ToolStatus({ event, result, state }: ToolCardProps) {
  const took = result ? Date.parse(result.time) - Date.parse(event.time) : 0
  const duration = took >= 1000 && <span className="text-muted-foreground tabular-nums">{formatDuration(took)}</span>
  return (
    <span className="ml-auto flex shrink-0 items-center gap-1.5 pl-1">
      {state === 'running' && (
        <span className="flex items-center gap-1.5 text-sky-700 dark:text-sky-400">
          <Elapsed since={event.time} />
          <Loader2 className="size-3.5 animate-spin" aria-label="Running" />
        </span>
      )}
      {state === 'waiting' && (
        <span className="flex items-center gap-1 font-medium text-amber-700 dark:text-amber-400">
          <ShieldQuestion className="size-3.5" aria-hidden />
          Needs approval
        </span>
      )}
      {state === 'stopped' && (
        <span className="flex items-center gap-1 text-muted-foreground">
          <CircleSlash className="size-3.5" aria-hidden />
          No result
        </span>
      )}
      {state === 'done' && (
        <>
          {duration}
          <Check className="size-3.5 text-emerald-600 dark:text-emerald-400" aria-label="Success" />
        </>
      )}
      {state === 'failed' && (
        <>
          {duration}
          <span className="flex items-center gap-1 font-medium text-red-700 dark:text-red-400">
            <X className="size-3.5" aria-hidden />
            Failed
          </span>
        </>
      )}
    </span>
  )
}

export function ToolCard({
  event,
  result,
  state,
  header,
  children,
}: ToolCardProps & { header: React.ReactNode; children: React.ReactNode }) {
  const firstLine = state === 'failed' ? result?.text?.split('\n').find(l => l.trim()) : undefined
  return (
    <Expandable
      className={cn(state === 'failed' && 'bg-destructive/5 ring-destructive/40')}
      header={
        <>
          {header}
          <ToolStatus event={event} result={result} state={state} />
        </>
      }
      summary={
        firstLine && (
          <span className="mt-0.5 block truncate pl-[1.125rem] font-mono text-red-700 dark:text-red-400">{firstLine.trim()}</span>
        )
      }
    >
      <div className="space-y-2">
        {children}
        {state === 'running' && <p className="text-xs text-muted-foreground">Still running. The output appears here when it finishes.</p>}
        {state === 'stopped' && <p className="text-xs text-muted-foreground">The turn ended before this call returned a result.</p>}
        {result && <ResultBlock content={result.text ?? ''} isError={result.is_error ?? false} />}
      </div>
    </Expandable>
  )
}

export function InputBlock({ input, label = 'Input' }: { input?: Record<string, unknown>; label?: string }) {
  if (!input || Object.keys(input).length === 0) return null
  return <TextBlock label={label} text={jsonText(input)} call />
}

export function Summary({ event }: { event: ChatEvent }) {
  return <span className={cn('min-w-0 truncate font-mono text-muted-foreground', inOrder)}>{callSummary(event.tool_name ?? '', event.input)}</span>
}

export function GenericCard(props: ToolCardProps) {
  const { event } = props
  return (
    <ToolCard
      {...props}
      header={
        <>
          <span className="max-w-1/2 shrink-0 truncate font-mono text-sky-700 dark:text-sky-400">{event.tool_name}</span>
          <Summary event={event} />
        </>
      }
    >
      <InputBlock input={event.input} />
    </ToolCard>
  )
}
