import { Link } from 'react-router-dom'
import { Crosshair } from 'lucide-react'
import { cn } from '../../../lib/utils'
import { inOrder, visibleText } from '../../../lib/call-text'
import { InputBlock, Summary, ToolCard, type ToolCardProps } from './GenericCard'

const PREFIX = 'mcp__artex__'

export function prettifyToolName(name: string): string {
  return name
    .replace(PREFIX, '')
    .split('_')
    .filter(Boolean)
    .map(w => w[0].toUpperCase() + w.slice(1))
    .join(' ')
}

function linkFor(key: string, value: unknown): string | null {
  if (typeof value !== 'string' && typeof value !== 'number') return null
  const id = encodeURIComponent(String(value))
  if (key === 'finding_id') return `/findings?id=${id}`
  if (key === 'asset_id') return `/assets?id=${id}`
  return null
}

export function ArtexToolCard(props: ToolCardProps) {
  const input = props.event.input ?? {}
  const links = Object.entries(input).flatMap(([k, v]) => {
    const to = linkFor(k, v)
    return to ? [{ key: k, value: String(v), to }] : []
  })

  return (
    <ToolCard
      {...props}
      header={
        <>
          <Crosshair className="size-3.5 shrink-0 text-muted-foreground" />
          <span className="shrink-0 font-medium text-sky-700 dark:text-sky-400">{prettifyToolName(props.event.tool_name ?? '')}</span>
          <Summary event={props.event} />
        </>
      }
    >
      {links.length > 0 && (
        <div className="flex flex-wrap gap-2 text-xs">
          {links.map(l => (
            <Link key={l.key} to={l.to} className={cn('font-mono text-primary underline underline-offset-2', inOrder)}>
              {l.key.replace('_id', '')} {visibleText(l.value)}
            </Link>
          ))}
        </div>
      )}
      <InputBlock input={props.event.input} />
    </ToolCard>
  )
}
