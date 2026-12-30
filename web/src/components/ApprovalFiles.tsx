import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ChevronRight } from 'lucide-react'
import { getApprovalFiles, type ApprovalFile } from '../lib/api/intercept'
import { inOrder, visibleText, writtenOut } from '../lib/call-text'
import { formatBytes } from '../lib/format'
import { cn } from '../lib/utils'

function visiblePath(path: string) {
  return visibleText(path).replace(/[\n\t]/g, writtenOut)
}

interface Props {
  id: string
  files?: ApprovalFile[]
  notes?: string[]
  unread?: string[]
  sameName?: boolean
  pending: boolean
}

function UnreadScripts({ names }: { names: string[] }) {
  return (
    <div className="space-y-0.5 text-xs whitespace-normal text-amber-800 dark:text-amber-300">
      <p className="font-medium">ARTEX did not check the script these run:</p>
      <ul>
        {names.map(n => (
          <li key={n} className={cn('font-mono break-all', inOrder)}>
            {visiblePath(n)}
          </li>
        ))}
      </ul>
      <p>It can change while the call waits, and after you approve.</p>
    </div>
  )
}

export function ApprovalFiles({ id, files = [], notes, unread, sameName, pending }: Props) {
  const [open, setOpen] = useState<string | null>(null)
  const { data, error } = useQuery({
    queryKey: ['approval-files', id],
    queryFn: () => getApprovalFiles(id),
    enabled: pending && open !== null,
    staleTime: Infinity,
    retry: false,
  })
  if (pending && files.length === 0 && unread?.length) return <UnreadScripts names={unread} />
  if (files.length === 0) return null
  const shown = data?.find(f => f.path === open)
  const list = (
    <div className="space-y-1.5">
      {notes && notes.length > 0 && (
        <div className="space-y-0.5 text-amber-800 dark:text-amber-300">
          <p className="font-medium">These may not be the files that run.</p>
          {notes.map(n => (
            <p key={n}>{n}</p>
          ))}
        </div>
      )}
      {sameName && <p className="text-muted-foreground">The command changes directory, so files with the same name are listed for each place it may be. Only one of them may run.</p>}
      <ul className="space-y-1">
        {files.map((f, i) => (
          <li key={i} className="rounded border bg-background/60">
            <button
              type="button"
              disabled={!pending || !f.sha256}
              aria-expanded={pending && f.sha256 ? open === f.path : undefined}
              onClick={() => setOpen(open === f.path ? null : f.path)}
              className="flex w-full items-start gap-1.5 px-2 py-1.5 text-left"
            >
              {pending && f.sha256 && <ChevronRight className={cn('mt-0.5 size-3 shrink-0 transition-transform', open === f.path && 'rotate-90')} />}
              <span className="min-w-0 flex-1">
                <span className={cn('block font-mono break-all', inOrder)}>{visiblePath(f.path)}</span>
                {f.sha256 ? (
                  <span className="block text-muted-foreground" title={f.sha256}>
                    {formatBytes(f.size ?? 0)}, SHA-256 <span className="font-mono">{f.sha256.slice(0, 12)}</span>
                  </span>
                ) : (
                  <span className="block text-amber-800 dark:text-amber-300">{f.note}</span>
                )}
              </span>
            </button>
            {pending && open === f.path && (
              <div className="space-y-1 border-t px-2 py-1.5">
                {error ? (
                  <p className="text-destructive">Could not load the file: {error.message}</p>
                ) : !data ? (
                  <p className="text-muted-foreground">Loading...</p>
                ) : !shown ? (
                  <p className="text-muted-foreground">A binary file, so its content is not shown.</p>
                ) : (
                  <>
                    <p className="text-amber-800 dark:text-amber-300">
                      Untrusted text: an agent or a target may have written it.
                      {shown.truncated && ` Only the first ${formatBytes(64 * 1024)} of ${formatBytes(f.size ?? 0)} are shown.`}
                    </p>
                    <pre tabIndex={0} aria-label={`Content of ${visiblePath(f.path)}`} className={cn('max-h-72 overflow-auto rounded bg-muted p-2 font-mono whitespace-pre-wrap break-all', inOrder)}>
                      {visibleText(shown.text)}
                    </pre>
                  </>
                )}
              </div>
            )}
          </li>
        ))}
      </ul>
    </div>
  )
  if (!pending) {
    return (
      <details className="text-xs whitespace-normal">
        <summary className="cursor-pointer text-muted-foreground">Files checked with this call ({files.length})</summary>
        <div className="pt-1.5">{list}</div>
      </details>
    )
  }
  return (
    <div className="space-y-1.5 text-xs whitespace-normal">
      <p className="font-medium">Files checked with this call</p>
      {list}
      {unread && unread.length > 0 && <UnreadScripts names={unread} />}
      <p className="text-muted-foreground">
        The call is refused if one of these files has changed when you approve. The command can also replace them itself, or run others, in ways ARTEX does not see, and a command still running in the background can change them after you approve.
      </p>
    </div>
  )
}
