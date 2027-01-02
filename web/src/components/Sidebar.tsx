import { useState, useEffect, useRef, type ReactNode } from 'react'
import { NavLink, useLocation } from 'react-router-dom'
import { ChevronDown, ChevronsLeft, ChevronsRight, Code, WifiOff } from 'lucide-react'
import { BrandMark } from './BrandMark'
import { cn } from '../lib/utils'
import { navGroups, type NavGroup } from '../lib/nav'
import { preloadPage } from '../lib/pages'
import { SOURCE_URL } from '../lib/source'
import { connectionLabels, useConnectionState } from '../hooks/useConnectionState'
import { badgeArrival, useNavBadges, type NavBadge } from '../hooks/useNavBadges'
import { useSSEStatus } from '../hooks/useSSEStatus'
import { useUnreadFindings, clearUnread } from '../hooks/useUnreadFindings'
import { usePreferences } from '../stores/preferences'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from './ui/collapsible'
import { Sheet, SheetContent, SheetDescription, SheetTitle } from './ui/sheet'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from './ui/tooltip'

const SOURCE_LABEL = 'Source (AGPL-3.0)'
const CLOSED_GROUPS_KEY = 'artex-nav-closed-groups'

function readClosedGroups(): string[] {
  try {
    const stored: unknown = JSON.parse(localStorage.getItem(CLOSED_GROUPS_KEY) ?? '[]')
    return Array.isArray(stored) ? stored : []
  } catch {
    return []
  }
}

function formatRelativeTime(date: Date): string {
  const seconds = Math.floor((Date.now() - date.getTime()) / 1000)
  if (seconds < 5) return 'just now'
  if (seconds < 60) return `${seconds}s ago`
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes}m ago`
  const hours = Math.floor(minutes / 60)
  return `${hours}h ago`
}

function RailTooltip({ label, rail, children }: { label: string; rail: boolean; children: ReactNode }) {
  const [open, setOpen] = useState(false)
  return (
    <Tooltip open={rail && open} onOpenChange={setOpen}>
      {/* NavLink cancels the click event, which stops Radix from closing the tooltip a tap opened. */}
      <TooltipTrigger asChild onClick={() => setOpen(false)}>
        <div>{children}</div>
      </TooltipTrigger>
      <TooltipContent side="right">{label}</TooltipContent>
    </Tooltip>
  )
}

function ConnectionRow({ rail }: { rail: boolean }) {
  const state = useConnectionState()
  const { lastEvent } = useSSEStatus()
  const [, tick] = useState(0)

  useEffect(() => {
    if (!lastEvent) return
    const id = setInterval(() => tick((n) => n + 1), 15_000)
    return () => clearInterval(id)
  }, [lastEvent])

  const label = connectionLabels[state]
  const activity = state === 'connected' && lastEvent ? `Last event ${formatRelativeTime(lastEvent)}` : ''

  return (
    <RailTooltip label={activity ? `${label}. ${activity}` : label} rail={rail}>
      <div className="flex h-7 items-center gap-3 px-3 text-xs text-muted-foreground">
        <span className="flex size-4 shrink-0 items-center justify-center" aria-hidden="true">
          {state === 'connected' && <span className="size-2 rounded-full bg-emerald-500" />}
          {(state === 'connecting' || state === 'reconnecting') && (
            <span className="size-2.5 animate-pulse rounded-full border-2 border-amber-500" />
          )}
          {state === 'disconnected' && <WifiOff className="size-3.5 text-destructive" />}
        </span>
        <span className={cn(rail && 'sr-only')}>
          {activity ? <><span className="sr-only">{label}. </span>{activity}</> : label}
        </span>
      </div>
    </RailTooltip>
  )
}

interface NavSectionProps {
  group: NavGroup
  rail: boolean
  open: boolean
  onOpenChange: (open: boolean) => void
  badges: Record<string, NavBadge | undefined>
  unread: number
  onNavigate?: () => void
}

function NavSection({ group, rail, open, onOpenChange, badges, unread, onNavigate }: NavSectionProps) {
  const { pathname } = useLocation()
  const hidesActive = !open && group.items.some((i) => i.to === pathname)
  const hidesUrgent = !open && group.items.some((i) => i.badgeKey && badges[i.badgeKey]?.urgent)

  return (
    <Collapsible open={rail || open} onOpenChange={onOpenChange}>
      {!rail && (
        <CollapsibleTrigger
          className={cn(
            'flex w-full items-center gap-2 rounded-md px-3 py-1.5 text-xs font-semibold text-muted-foreground hover:text-foreground',
            hidesActive && 'text-foreground',
          )}
        >
          {group.label}
          {hidesUrgent && (
            <span className="size-2 rounded-full bg-destructive">
              <span className="sr-only">, needs attention</span>
            </span>
          )}
          <ChevronDown className={cn('ml-auto size-3 transition-transform duration-150', !open && '-rotate-90')} />
        </CollapsibleTrigger>
      )}
      <CollapsibleContent className="space-y-0.5">
        {group.items.map(({ to, icon: Icon, label, badgeKey }) => {
          const badge = badgeKey ? badges[badgeKey] : undefined
          const name = badge ? `${label}, ${badge.description}` : label
          const showUnreadDot = to === '/findings' && unread > 0 && pathname !== to
          return (
            <RailTooltip key={to} label={name} rail={rail}>
              <NavLink
                to={to}
                aria-label={name}
                end={to === '/'}
                onClick={onNavigate}
                onPointerEnter={() => preloadPage(to)}
                onFocus={() => preloadPage(to)}
                className={({ isActive }) =>
                  cn(
                    'flex items-center gap-3 rounded-md px-3 py-2.5 text-sm font-medium transition-colors md:py-1.5',
                    isActive
                      ? 'bg-accent text-accent-foreground'
                      : 'text-muted-foreground hover:bg-accent/50 hover:text-accent-foreground',
                  )
                }
              >
                <span className={cn('relative shrink-0', rail && 'my-0.5')}>
                  <Icon className="size-4" />
                  {badge && rail && (
                    <span
                      data-slot="nav-badge-dot"
                      className={cn(
                        'absolute -top-1 -right-1.5 block size-2 rounded-full',
                        badge.urgent ? 'bg-destructive' : 'bg-muted-foreground',
                        badge.arriving && badgeArrival,
                      )}
                    />
                  )}
                  {showUnreadDot && !(badge && rail) && (
                    <span className="absolute -top-0.5 -right-0.5 block size-2 rounded-full bg-primary" />
                  )}
                </span>
                {!rail && <span>{label}</span>}
                {badge && !rail && (
                  <span
                    className={cn(
                      'ml-auto inline-flex items-center justify-center rounded-full px-1.5 py-0.5 text-xs font-semibold leading-none',
                      badge.urgent ? 'bg-destructive/15 text-destructive' : 'bg-muted text-muted-foreground',
                      badge.arriving && badgeArrival,
                    )}
                  >
                    {badge.count}
                  </span>
                )}
              </NavLink>
            </RailTooltip>
          )
        })}
      </CollapsibleContent>
    </Collapsible>
  )
}

function SidebarBody({ rail = false, onNavigate, collapseButton }: { rail?: boolean; onNavigate?: () => void; collapseButton?: ReactNode }) {
  const unread = useUnreadFindings()
  const badges = useNavBadges()
  const { pathname } = useLocation()
  const navRef = useRef<HTMLElement>(null)
  const [closedGroups, setClosedGroups] = useState(readClosedGroups)

  useEffect(() => {
    navRef.current?.querySelector('[aria-current="page"]')?.scrollIntoView({ block: 'nearest' })
  }, [pathname])

  function setGroupOpen(label: string, open: boolean) {
    const next = open ? closedGroups.filter((g) => g !== label) : [...closedGroups, label]
    setClosedGroups(next)
    try { localStorage.setItem(CLOSED_GROUPS_KEY, JSON.stringify(next)) } catch {}
  }

  return (
    <TooltipProvider disableHoverableContent>
      <div className="flex h-12 shrink-0 items-center gap-2 px-3.5">
        <BrandMark className="size-7 shrink-0" />
        {!rail && (
          <span className="text-lg font-bold tracking-tight">
            ARTEX<span className="text-sky-600 dark:text-sky-400">-CC</span>
          </span>
        )}
      </div>
      <nav ref={navRef} aria-label="Main" className="no-scrollbar min-h-0 flex-1 scroll-py-10 space-y-2 overflow-y-auto scroll-fade-y px-2 pb-2 [--scroll-fade-reveal:1rem]">
        {navGroups.map((group) => (
          <NavSection
            key={group.label}
            group={group}
            rail={rail}
            open={!closedGroups.includes(group.label)}
            onOpenChange={(open) => setGroupOpen(group.label, open)}
            badges={badges}
            unread={unread}
            onNavigate={onNavigate}
          />
        ))}
      </nav>
      <div className="shrink-0 border-t border-border p-2">
        <ConnectionRow rail={rail} />
        <div className={cn('flex items-center', rail && 'flex-col')}>
          <div className="min-w-0 flex-1">
            <RailTooltip label={SOURCE_LABEL} rail={rail}>
              <a
                href={SOURCE_URL}
                target="_blank"
                rel="noreferrer"
                aria-label={SOURCE_LABEL}
                className="flex h-8 items-center gap-3 rounded-md px-3 text-xs text-muted-foreground transition-colors hover:text-foreground"
              >
                <Code className="size-4 shrink-0" />
                {!rail && <span>{SOURCE_LABEL}</span>}
              </a>
            </RailTooltip>
          </div>
          {collapseButton}
        </div>
      </div>
    </TooltipProvider>
  )
}

interface SidebarProps {
  mobileOpen: boolean
  onMobileClose: () => void
}

export function Sidebar({ mobileOpen, onMobileClose }: SidebarProps) {
  const { sidebar_collapsed: collapsed, setSidebarCollapsed } = usePreferences()
  const { pathname } = useLocation()

  useEffect(() => {
    if (pathname === '/findings') clearUnread()
  }, [pathname])

  const collapseLabel = collapsed ? 'Expand sidebar' : 'Collapse sidebar'
  const CollapseIcon = collapsed ? ChevronsRight : ChevronsLeft

  return (
    <>
      <aside
        className={cn(
          'hidden h-full shrink-0 flex-col border-r border-border bg-card text-card-foreground md:flex',
          collapsed ? 'w-14' : 'w-56',
        )}
      >
        <SidebarBody
          rail={collapsed}
          collapseButton={
            <button
              type="button"
              onClick={() => setSidebarCollapsed(!collapsed)}
              aria-label={collapseLabel}
              title={`${collapseLabel} (Ctrl+B)`}
              className="flex h-8 w-10 shrink-0 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-accent/50 hover:text-accent-foreground"
            >
              <CollapseIcon className="size-4" />
            </button>
          }
        />
      </aside>
      <Sheet open={mobileOpen} onOpenChange={(open) => { if (!open) onMobileClose() }}>
        <SheetContent side="left" className="gap-0 bg-card data-[side=left]:w-64">
          <SheetTitle className="sr-only">Navigation</SheetTitle>
          <SheetDescription className="sr-only">Pages in ARTEX-CC</SheetDescription>
          <SidebarBody onNavigate={onMobileClose} />
        </SheetContent>
      </Sheet>
    </>
  )
}
