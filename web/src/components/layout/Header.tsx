import { Menu, Monitor, Moon, Search, Sun } from 'lucide-react'
import { Button } from '../ui/button'
import { Separator } from '../ui/separator'
import { Kbd } from '../ui/kbd'
import { ConnectionStatus } from '../ConnectionStatus'
import { IconTooltip } from './IconTooltip'
import { LogoutButton } from './LogoutButton'
import { badgeArrival, useNavBadges } from '../../hooks/useNavBadges'
import { useUnreadFindings } from '../../hooks/useUnreadFindings'
import { usePreferences, type ThemeMode } from '../../stores/preferences'
import { cn } from '../../lib/utils'

const nextTheme: Record<ThemeMode, ThemeMode> = { light: 'dark', dark: 'system', system: 'light' }
const themeIcon = { light: Sun, dark: Moon, system: Monitor }

interface HeaderProps {
  onToggleSidebar: () => void
  onOpenPalette: () => void
}

export function Header({ onToggleSidebar, onOpenPalette }: HeaderProps) {
  const { theme_mode, setThemeMode } = usePreferences()
  const { scope, intercept } = useNavBadges()
  const unread = useUnreadFindings()
  const ThemeIcon = themeIcon[theme_mode]
  const themeLabel = `Theme: ${theme_mode}. Switch to ${nextTheme[theme_mode]}`

  return (
    <header className="sticky top-0 z-30 flex h-12 shrink-0 items-center justify-between gap-2 border-b bg-background/50 px-2 backdrop-blur-md md:px-4">
      <div className="flex items-center gap-1">
        <Button
          variant="ghost"
          size="icon"
          onClick={onToggleSidebar}
          aria-label="Toggle sidebar"
          title="Toggle sidebar (Ctrl+B)"
          className="relative max-md:size-10"
        >
          <Menu className="size-4" />
          {(scope || intercept || unread > 0) && (
            <span
              className={cn('absolute top-2 right-2 size-2 rounded-full bg-destructive md:hidden', intercept?.arriving && badgeArrival)}
            />
          )}
        </Button>
        <Separator orientation="vertical" className="mx-2 data-vertical:h-4 data-vertical:self-center" />
        <Button
          variant="ghost"
          size="sm"
          onClick={onOpenPalette}
          aria-label="Open command palette"
          className="gap-2 text-muted-foreground max-md:h-10 max-sm:w-10"
        >
          <Search className="size-4" />
          <span className="hidden sm:inline">Search</span>
          <Kbd className="hidden sm:inline-flex">Ctrl K</Kbd>
        </Button>
      </div>
      <div className="flex min-w-0 items-center gap-2">
        <ConnectionStatus />
        <IconTooltip label={themeLabel}>
          <Button
            variant="ghost"
            size="icon"
            onClick={() => setThemeMode(nextTheme[theme_mode])}
            aria-label={themeLabel}
            className="max-md:size-10"
          >
            <ThemeIcon className="size-4" />
          </Button>
        </IconTooltip>
        <LogoutButton />
      </div>
    </header>
  )
}
