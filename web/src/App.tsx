import { lazy, Suspense, useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { Routes, Route, useLocation, useNavigate } from 'react-router-dom'
import { CommandPalette } from './components/CommandPalette'
import { ErrorBoundary } from './components/ErrorBoundary'
import { ShortcutsHelp } from './components/ShortcutsHelp'
import { Sidebar } from './components/Sidebar'
import { Header } from './components/layout/Header'
import { Toaster } from './components/ui/sonner'
import { useApplyPreferences, usePreferences } from './stores/preferences'
import { pageLoaders, usePagePending } from './lib/pages'
import { cn } from './lib/utils'
import { useKeyboardShortcuts } from './hooks/useKeyboardShortcuts'
import { useDocumentTitle } from './hooks/useDocumentTitle'
import { APPROVAL_TOASTER } from './hooks/useApprovalToast'
import { useSSERefresh } from './hooks/useSSERefresh'
import { AUTH_REQUIRED_EVENT, checkAuthStatus } from './lib/auth'
import { Dashboard } from './pages/Dashboard'
import { DemoBanner } from './demo/DemoBanner'

const Tasks = lazy(pageLoaders['/tasks'])
const Commands = lazy(pageLoaders['/commands'])
const Usage = lazy(pageLoaders['/usage'])
const Workspace = lazy(pageLoaders['/workspace'])
const Graph = lazy(pageLoaders['/graph'])
const Findings = lazy(pageLoaders['/findings'])
const Traffic = lazy(pageLoaders['/traffic'])
const Activity = lazy(pageLoaders['/activity'])
const Assets = lazy(pageLoaders['/assets'])
const Coverage = lazy(pageLoaders['/coverage'])
const Report = lazy(pageLoaders['/report'])
const Credentials = lazy(pageLoaders['/credentials'])
const Search = lazy(pageLoaders['/search'])
const Chat = lazy(pageLoaders['/chat'])
const Agents = lazy(pageLoaders['/agents'])
const Mcp = lazy(pageLoaders['/mcp-servers'])
const Tools = lazy(pageLoaders['/tools'])
const Intercept = lazy(pageLoaders['/intercept'])
const Logs = lazy(pageLoaders['/logs'])
const Settings = lazy(pageLoaders['/settings'])
const Scope = lazy(pageLoaders['/scope'])
const NotFound = lazy(() => import('./pages/NotFound'))
const Login = lazy(pageLoaders['/login'])
const Setup = lazy(pageLoaders['/setup'])

function PageLoader() {
  return (
    <div className="animate-in fade-in delay-200 duration-200 fill-mode-backwards">
      <div className="p-6 space-y-4 animate-pulse">
        <div className="h-6 w-48 rounded bg-muted" />
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map(i => (
            <div key={i} className="h-24 rounded-lg bg-muted" />
          ))}
        </div>
        <div className="h-64 rounded-lg bg-muted" />
      </div>
    </div>
  )
}

function PagePendingBar() {
  const pending = usePagePending()
  return (
    <div role="status" className="no-print relative z-20 h-0">
      {pending && (
        <>
          <div className="h-0.5 animate-pulse bg-ring" />
          <span className="sr-only">Loading page</span>
        </>
      )}
    </div>
  )
}

function MainLayout() {
  useKeyboardShortcuts()
  useDocumentTitle()

  const { pathname } = useLocation()
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)
  const [showHelp, setShowHelp] = useState(false)
  const [showPalette, setShowPalette] = useState(false)
  const toggleHelp = useCallback(() => setShowHelp(v => !v), [])
  const togglePalette = useCallback(() => setShowPalette(v => !v), [])
  const closeOverlays = useCallback(() => {
    setMobileMenuOpen(false)
    setShowHelp(false)
    setShowPalette(false)
  }, [])
  useSSERefresh(closeOverlays)
  const { sidebar_collapsed, setSidebarCollapsed, content_layout } = usePreferences()
  const mainRef = useRef<HTMLElement>(null)

  useLayoutEffect(() => {
    if (mainRef.current) mainRef.current.scrollTop = 0
  }, [pathname])

  useEffect(() => {
    const mq = window.matchMedia('(min-width: 768px)')
    const closeDrawer = () => setMobileMenuOpen(false)
    mq.addEventListener('change', closeDrawer)
    return () => mq.removeEventListener('change', closeDrawer)
  }, [])

  const toggleSidebar = useCallback(() => {
    if (window.matchMedia('(min-width: 768px)').matches) setSidebarCollapsed(!sidebar_collapsed)
    else setMobileMenuOpen(v => !v)
  }, [sidebar_collapsed, setSidebarCollapsed])

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key === 'b') {
        e.preventDefault()
        toggleSidebar()
      }
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [toggleSidebar])

  useEffect(() => {
    window.addEventListener('toggle-shortcuts-help', toggleHelp)
    return () => window.removeEventListener('toggle-shortcuts-help', toggleHelp)
  }, [toggleHelp])

  useEffect(() => {
    window.addEventListener('toggle-command-palette', togglePalette)
    return () => window.removeEventListener('toggle-command-palette', togglePalette)
  }, [togglePalette])

  return (
    <div className="flex h-dvh bg-background text-foreground">
      <Sidebar mobileOpen={mobileMenuOpen} onMobileClose={() => setMobileMenuOpen(false)} />
      <div className="flex min-w-0 flex-1 flex-col">
        {import.meta.env.MODE === 'demo' && <DemoBanner />}
        <Header onToggleSidebar={toggleSidebar} onOpenPalette={() => setShowPalette(true)} />
        <PagePendingBar />
        <main ref={mainRef} className={cn('flex-1 overflow-y-auto', content_layout === 'centered' && 'mx-auto w-full max-w-screen-2xl')}>
          <ErrorBoundary resetKey={pathname}>
            <Suspense fallback={<PageLoader />}>
              <div key={pathname} className="h-full animate-page-enter">
                <Routes>
                  <Route path="/" element={<Dashboard />} />
                  <Route path="/graph" element={<Graph />} />
                  <Route path="/findings" element={<Findings />} />
                  <Route path="/traffic" element={<Traffic />} />
                  <Route path="/activity" element={<Activity />} />
                  <Route path="/assets" element={<Assets />} />
                  <Route path="/coverage" element={<Coverage />} />
                  <Route path="/credentials" element={<Credentials />} />
                  <Route path="/report" element={<Report />} />
                  <Route path="/tasks" element={<Tasks />} />
                  <Route path="/scope" element={<Scope />} />
                  <Route path="/chat" element={<Chat />} />
                  <Route path="/agents" element={<Agents />} />
                  <Route path="/mcp-servers" element={<Mcp />} />
                  <Route path="/tools" element={<Tools />} />
                  <Route path="/intercept" element={<Intercept />} />
                  <Route path="/commands" element={<Commands />} />
                  <Route path="/usage" element={<Usage />} />
                  <Route path="/workspace" element={<Workspace />} />
                  <Route path="/logs" element={<Logs />} />
                  <Route path="/search" element={<Search />} />
                  <Route path="/settings" element={<Settings />} />
                  <Route path="*" element={<NotFound />} />
                </Routes>
              </div>
            </Suspense>
          </ErrorBoundary>
        </main>
      </div>
      <ShortcutsHelp open={showHelp} onClose={() => setShowHelp(false)} />
      <CommandPalette open={showPalette} onClose={() => setShowPalette(false)} />
      <Toaster id={APPROVAL_TOASTER} className="approval-toaster" customAriaLabel="Waiting approval" hotkey={[]} />
      <Toaster />
    </div>
  )
}

function AuthGate({ children }: { children: ReactNode }) {
  const navigate = useNavigate()
  const location = useLocation()
  const path = location.pathname

  useEffect(() => {
    if (path === '/login' || path === '/setup') return
    let cancelled = false
    checkAuthStatus()
      .then(({ initialized, auth_required }) => {
        if (!cancelled && auth_required && !initialized) navigate('/setup', { replace: true })
      })
      .catch(() => undefined)
    return () => {
      cancelled = true
    }
  }, [path, navigate])

  useEffect(() => {
    const onUnauthorized = () => {
      if (path === '/login' || path === '/setup') return
      navigate('/login', { replace: true, state: { from: path + location.search } })
    }
    window.addEventListener(AUTH_REQUIRED_EVENT, onUnauthorized)
    return () => window.removeEventListener(AUTH_REQUIRED_EVENT, onUnauthorized)
  }, [path, location.search, navigate])

  return children
}

export default function App() {
  useApplyPreferences()

  return (
    <AuthGate>
      <Suspense fallback={<PageLoader />}>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/setup" element={<Setup />} />
          <Route path="*" element={<MainLayout />} />
        </Routes>
      </Suspense>
    </AuthGate>
  )
}
