import { Fragment, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { formatBytes } from '../../lib/format'
import { inOrder, isShellCall, jsonText, MAX_SHOWN, visibleText } from '../../lib/call-text'
import { cn } from '../../lib/utils'
import { CopyButton } from './CopyButton'

const MAX_ARGS = 50

// Whether the box is taller inside than out. Phones draw no scrollbar.
function useOverflow() {
  const ref = useRef<HTMLDivElement | null>(null)
  const [overflows, setOverflows] = useState(false)
  useLayoutEffect(() => {
    const measure = () => ref.current && setOverflows(ref.current.scrollHeight > ref.current.clientHeight + 1)
    measure()
    window.addEventListener('resize', measure)
    return () => window.removeEventListener('resize', measure)
  })
  return { ref, overflows }
}

export function ScrollToRead({ className, children }: { className?: string; children: React.ReactNode }) {
  const { ref, overflows } = useOverflow()
  return (
    <>
      <div ref={ref} className={cn('min-w-0 overflow-y-auto', className)}>
        {children}
      </div>
      {overflows && <p className="text-xs font-medium">Scroll to read all of the call before you decide.</p>}
    </>
  )
}

function CallText({ text, copyLabel }: { text: string; copyLabel?: string }) {
  const [all, setAll] = useState(false)
  const clipped = !all && text.length > MAX_SHOWN
  const shown = useMemo(() => visibleText(clipped ? text.slice(0, MAX_SHOWN) : text), [text, clipped])
  const { ref, overflows } = useOverflow()
  const lines = useMemo(() => text.split('\n').length, [text])
  return (
    <div className="min-w-0 space-y-1">
      <div className="flex items-start gap-1 rounded-md border border-border bg-background">
        <div ref={ref} className="max-h-72 min-w-0 flex-1 overflow-auto">
          <pre className={cn('p-2 font-mono text-xs whitespace-pre-wrap break-all', inOrder)}>{shown}</pre>
        </div>
        {copyLabel && <CopyButton text={text} label={copyLabel} className="m-0.5" />}
      </div>
      {clipped ? (
        <p className="text-xs font-medium">
          Only the first {formatBytes(MAX_SHOWN)} of {formatBytes(text.length)} are shown.{' '}
          <button type="button" className="underline underline-offset-2" onClick={() => setAll(true)}>
            Show all of it
          </button>
        </p>
      ) : (
        (overflows || lines > 16 || text.length > 1500) && (
          <p className="text-xs font-medium">
            {lines > 1 ? `${lines} lines` : `${text.length.toLocaleString()} characters`}: scroll to read all of it before you decide.
          </p>
        )
      )}
    </div>
  )
}

function ArgValue({ value }: { value: unknown }) {
  const text = useMemo(() => (typeof value === 'string' && value !== '' ? value : jsonText(value)), [value])
  if (text.length > 200 || text.includes('\n')) return <CallText text={text} />
  return <span className={cn('font-mono break-all whitespace-pre-wrap', inOrder)}>{visibleText(text)}</span>
}

export function ApprovalRequest({
  toolName,
  input: given,
  dir,
}: {
  toolName: string
  input?: Record<string, unknown> | null
  dir?: string
}) {
  const [allArgs, setAllArgs] = useState(false)
  const input = given ?? {}
  const command = isShellCall(toolName) && typeof input.command === 'string' ? input.command : undefined
  const description = command !== undefined && typeof input.description === 'string' ? input.description : undefined
  const args = Object.entries(input).filter(([k]) => !(k === 'command' && command !== undefined) && !(k === 'description' && description !== undefined))
  const shown = allArgs ? args : args.slice(0, MAX_ARGS)
  return (
    <div className="min-w-0 space-y-1.5">
      {command !== undefined && <CallText text={command} copyLabel="Copy the command" />}
      {dir && (
        <p className="text-xs">
          Runs in <span className={cn('font-mono break-all', inOrder)}>{visibleText(dir)}</span>
        </p>
      )}
      {description !== undefined && (
        <div className="text-xs">
          Agent's description: <ArgValue value={description} />
        </div>
      )}
      {command === undefined && args.length === 0 && <p className="text-xs text-muted-foreground">No arguments.</p>}
      {args.length > 0 && (
        <div className="space-y-1 text-xs">
          <div className="flex items-center justify-between gap-2 text-muted-foreground">
            <span>{command === undefined ? 'Arguments' : 'Other arguments'}, as the agent wrote them</span>
            {command === undefined && <CopyButton text={jsonText(input)} label="Copy the call" />}
          </div>
          <dl className="grid grid-cols-[fit-content(40%)_minmax(0,1fr)] items-baseline gap-x-3 gap-y-1">
            {shown.map(([k, v]) => (
              <Fragment key={k}>
                <dt className={cn('font-mono break-all whitespace-pre-wrap text-muted-foreground', inOrder)}>{visibleText(k) || '""'}</dt>
                <dd className="min-w-0">
                  <ArgValue value={v} />
                </dd>
              </Fragment>
            ))}
          </dl>
          {args.length > shown.length && (
            <p className="font-medium">
              {(args.length - shown.length).toLocaleString()} more arguments are not shown.{' '}
              <button type="button" className="underline underline-offset-2" onClick={() => setAllArgs(true)}>
                Show all of them
              </button>
            </p>
          )}
        </div>
      )}
    </div>
  )
}
