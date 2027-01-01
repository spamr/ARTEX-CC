import type { ReactNode } from 'react'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '../ui/tooltip'

// For buttons at the edge of the window, where the browser can cut off a title.
export function IconTooltip({ label, children }: { label: string; children: ReactNode }) {
  return (
    <TooltipProvider delayDuration={300} disableHoverableContent>
      <Tooltip>
        <TooltipTrigger asChild>{children}</TooltipTrigger>
        <TooltipContent side="bottom" collisionPadding={8}>{label}</TooltipContent>
      </Tooltip>
    </TooltipProvider>
  )
}
