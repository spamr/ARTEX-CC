import { Terminal } from 'lucide-react'
import { inOrder, visibleText } from '../../../lib/call-text'
import { truncate } from '../../../lib/format'
import { cn } from '../../../lib/utils'
import { InputBlock, TextBlock, ToolCard, type ToolCardProps } from './GenericCard'

export function BashCard(props: ToolCardProps) {
  const { command: given, ...others } = props.event.input ?? {}
  const command = typeof given === 'string' ? given : ''
  const description = typeof others.description === 'string' ? others.description : ''

  return (
    <ToolCard
      {...props}
      header={
        <>
          <Terminal className="size-3.5 shrink-0 text-muted-foreground" />
          <span className="shrink-0 font-mono text-sky-700 dark:text-sky-400">{props.event.tool_name}</span>
          <span className={cn('min-w-0 truncate text-muted-foreground', inOrder)}>
            {description && (
              <>
                Agent: <span className="mr-2 text-foreground">{visibleText(truncate(description, 80))}</span>
              </>
            )}
            <span className="font-mono">{visibleText(truncate(command, 300))}</span>
          </span>
        </>
      }
    >
      {command && <TextBlock label="Command" text={command} call />}
      <InputBlock input={others} label="Other arguments" />
    </ToolCard>
  )
}
