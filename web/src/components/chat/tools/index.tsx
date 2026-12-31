import { memo } from 'react'
import { ArtexToolCard } from './ArtexToolCard'
import { BashCard } from './BashCard'
import { FileCard } from './FileCard'
import { GenericCard, type ToolCardProps } from './GenericCard'

export { ArtexToolCard, BashCard, FileCard, GenericCard }
export { Expandable, InputBlock, ResultBlock, type ToolState } from './GenericCard'

const FILE_TOOLS = new Set(['Read', 'Edit', 'MultiEdit', 'Write'])

export const ToolRenderer = memo(function ToolRenderer(props: ToolCardProps) {
  const name = props.event.tool_name ?? ''
  if (name === 'Bash' || name === 'BashOutput') return <BashCard {...props} />
  if (FILE_TOOLS.has(name)) return <FileCard {...props} />
  if (name.startsWith('mcp__artex__')) return <ArtexToolCard {...props} />
  return <GenericCard {...props} />
})
