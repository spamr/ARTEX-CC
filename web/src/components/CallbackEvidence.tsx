import { useQuery } from '@tanstack/react-query'
import { ChevronRight } from 'lucide-react'
import { useState } from 'react'
import { getCallback } from '../lib/api'
import type { Callback, CallbackBinding, CallbackDetail } from '../lib/types'
import { cn, formatBytes } from '../lib/utils'
import { ErrorNotice } from './DataStates'
import { TimeAgo } from './TimeAgo'
import { Badge } from './ui/badge'
import { Skeleton } from './ui/skeleton'

// The sender wrote all of this, so it stays apart from the protocol and the role.
function callbackTarget(c: Callback) {
  return [c.http_method || c.dns_qtype, c.query_name || c.full_id || c.subdomain].filter(Boolean).join(' ')
}

function rawCallback({ interaction: c, body }: CallbackDetail) {
  const head = (c.headers ?? []).map(h => `${h.name}: ${h.value}`)
  if (c.http_method || c.http_path) head.unshift([c.http_method, c.http_path].filter(Boolean).join(' '))
  return [head.join('\n'), body].filter(Boolean).join('\n\n')
}

function CallbackContent({ id }: { id: number }) {
  const { data, error, refetch } = useQuery({
    queryKey: ['callback', id],
    queryFn: () => getCallback(id),
    staleTime: Infinity, // a stored callback never changes
  })
  if (error) return <ErrorNotice what={`callback #${id}`} error={error} onRetry={() => refetch()} />
  if (!data) return <Skeleton role="status" aria-label="Loading callback" className="h-16" />
  const raw = rawCallback(data)
  return (
    <>
      {raw ? (
        <pre
          tabIndex={0}
          aria-label="Headers and body"
          // The Findings page moves to another finding on these keys.
          onKeyDown={e => (e.key === 'ArrowUp' || e.key === 'ArrowDown') && e.stopPropagation()}
          className="max-h-64 overflow-auto rounded-md border border-border bg-background/60 p-2 font-mono text-xs break-all whitespace-pre-wrap text-foreground"
        >
          {raw}
        </pre>
      ) : (
        <p className="text-xs text-muted-foreground">No headers or body were recorded.</p>
      )}
      {data.body_truncated && (
        <p className="mt-1 text-xs text-muted-foreground">
          Only the start of the {formatBytes(data.interaction.body_size ?? 0)} body was kept.
        </p>
      )}
    </>
  )
}

function CallbackRow({ binding }: { binding: CallbackBinding }) {
  const [open, setOpen] = useState(false)
  const c = binding.interaction
  const target = callbackTarget(c)
  return (
    <li className="rounded-md border border-border bg-muted text-sm">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(v => !v)}
        className="flex w-full items-start gap-2 rounded-md px-3 py-2 text-left"
      >
        <ChevronRight className={cn('mt-0.5 size-3.5 shrink-0 text-muted-foreground transition-transform duration-150', open && 'rotate-90')} />
        <span className="min-w-0 flex-1">
          <span className="font-mono text-foreground">{c.protocol.toUpperCase()}</span>
          <Badge variant="default" className="ml-2">
            {binding.role}
          </Badge>
          {c.in_scope_source && (
            <Badge variant="default" className="ml-1" title="The sender's address is in scope">
              in scope
            </Badge>
          )}
          {target && <span className={cn('mt-0.5 block font-mono text-xs break-all text-muted-foreground', !open && 'line-clamp-1')}><bdi>{target}</bdi></span>}
          <span className="mt-0.5 block text-xs break-all text-muted-foreground">
            {c.source_ip && (
              <>
                from <bdi className="font-mono">{c.source_ip}</bdi>,{' '}
              </>
            )}
            <TimeAgo ts={c.received_at} />
          </span>
          {c.label && <span className={cn('mt-0.5 block text-xs text-muted-foreground', !open && 'line-clamp-1')}>Planted in: {c.label}</span>}
          {binding.note && <span className={cn('mt-0.5 block text-xs text-muted-foreground', !open && 'line-clamp-1')}>{binding.note}</span>}
        </span>
      </button>
      {open && (
        <div className="px-3 pb-3">
          <CallbackContent id={c.id} />
        </div>
      )}
    </li>
  )
}

export function CallbackEvidence({ bindings }: { bindings: CallbackBinding[] }) {
  return (
    <div>
      <h3 className="mb-1 text-xs font-semibold text-muted-foreground">Callback evidence ({bindings.length})</h3>
      <p className="mb-2 text-xs text-muted-foreground">
        A callback shows that something reached the listener, not who sent it.
      </p>
      <ul className="flex flex-col gap-2">
        {bindings.map(b => (
          <CallbackRow key={b.id} binding={b} />
        ))}
      </ul>
    </div>
  )
}
