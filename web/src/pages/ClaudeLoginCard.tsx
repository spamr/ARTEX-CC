import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ExternalLink, LogIn } from 'lucide-react'
import { toast } from 'sonner'
import {
  CALLBACK_PORTS,
  cancelClaudeLogin,
  claudeAccountsKey,
  claudeLoginKey,
  getClaudeLogin,
  loginActive,
  signInURL,
  startClaudeLogin,
} from '../lib/api/accounts'
import type { ClaudeAccount, ClaudeAccounts, ClaudeLoginInfo, ClaudeLoginMethod, ClaudeLoginStatus } from '../lib/api/accounts'
import { Button } from '../components/ui/button'
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '../components/ui/card'
import { Input } from '../components/ui/input'
import { Label } from '../components/ui/label'
import { RadioGroup, RadioGroupItem } from '../components/ui/radio-group'

const methods: { value: ClaudeLoginMethod; label: string }[] = [
  { value: 'claudeai', label: 'Claude subscription' },
  { value: 'console', label: 'Anthropic Console' },
  { value: 'sso', label: 'SSO' },
]

function Code({ children }: { children: string }) {
  return <code className="font-mono">{children}</code>
}

function remaining(expiresAt: string | undefined, now: number) {
  if (!expiresAt) return ''
  const s = Math.max(0, Math.round((new Date(expiresAt).getTime() - now) / 1000))
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`
}

function Countdown({ expiresAt }: { expiresAt?: string }) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(t)
  }, [])
  return <span className="font-mono tabular-nums">{remaining(expiresAt, now)}</span>
}

function WhereNote({ info }: { info: ClaudeLoginInfo }) {
  if (info.mode === 'local') {
    return (
      <p className="text-xs text-muted-foreground">
        The sign-in page returns to <Code>claude</Code> on <Code>localhost</Code>, so finish it in a browser on the
        machine that runs ARTEX.
      </p>
    )
  }
  return (
    <p className="text-xs text-muted-foreground">
      The sign-in page returns to <Code>claude</Code> on <Code>localhost</Code> of the Docker host, on one of the ports{' '}
      {CALLBACK_PORTS}, so finish it in a browser on the Docker host. From another machine, forward the port shown once
      the sign-in starts to the Docker host with <Code>ssh -L</Code>.
    </p>
  )
}

function Unavailable({ info }: { info: ClaudeLoginInfo }) {
  if (info.mode === 'unavailable') {
    return <p className="text-sm text-muted-foreground">Signing in from the web UI is not available on this platform. Use a terminal below.</p>
  }
  return (
    <div className="space-y-2 text-sm">
      <p className="text-muted-foreground">
        The claude-login service is not available, so the web UI cannot sign in yet. An API key account, at the bottom of this
        page, works without it.
      </p>
      <p className="text-muted-foreground">
        The service runs the sign-in in its own container and publishes the callback ports {CALLBACK_PORTS} on the Docker host's{' '}
        <Code>127.0.0.1</Code>. To turn it on, add this line to <Code>.env</Code> next to <Code>docker-compose.yml</Code>{' '}
        and run <Code>docker compose up -d</Code>:
      </p>
      <pre className="overflow-x-auto rounded-md bg-muted p-3 font-mono text-xs">COMPOSE_PROFILES=login</pre>
      {info.error && <p className="text-xs text-muted-foreground">{info.error}</p>}
    </div>
  )
}

function LoginProgress({
  login,
  host,
  popupBlocked,
  onCancel,
  canceling,
}: {
  login: ClaudeLoginStatus
  host: string
  popupBlocked: boolean
  onCancel: () => void
  canceling: boolean
}) {
  const url = signInURL(login.url)
  return (
    <div className="space-y-3 rounded-md border border-border p-3">
      <p className="text-sm">
        {login.state === 'starting' ? 'Starting claude for ' : 'Waiting for you to finish signing in to '}
        <span className="font-medium">{login.label}</span>. <Countdown expiresAt={login.expires_at} /> left.
      </p>
      {login.url && !url && (
        <p className="text-xs text-destructive">
          The sign-in address is not one of Anthropic's, so it was not opened. Cancel, and check the server's log.
        </p>
      )}
      {url && (
        <p className="text-xs text-muted-foreground">
          {popupBlocked ? 'The browser blocked the new tab. ' : 'The sign-in page opened in a new tab. '}
          <a href={url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-primary underline">
            Open the sign-in page
            <ExternalLink className="size-3" />
          </a>
          {login.callback_port ? (
            <>
              {' '}
              It returns to <Code>{`localhost:${login.callback_port}`}</Code>. From another machine, forward that port,
              then reload the page that failed to load: <Code>{`ssh -L ${login.callback_port}:127.0.0.1:${login.callback_port} ${host}`}</Code>
            </>
          ) : null}
        </p>
      )}
      <Button variant="outline" size="sm" disabled={canceling} onClick={onCancel}>
        Cancel
      </Button>
    </div>
  )
}

// prompt changes each time the operator is sent here to sign in: the form then
// takes defaultLabel and the focus.
export default function ClaudeLoginCard({
  prompt,
  defaultLabel,
  onSignedIn,
}: {
  prompt?: string
  defaultLabel?: string
  onSignedIn?: (account: ClaudeAccount) => void
}) {
  const queryClient = useQueryClient()
  const [label, setLabel] = useState('')
  const [method, setMethod] = useState<ClaudeLoginMethod>('claudeai')
  const [email, setEmail] = useState('')
  const tab = useRef<Window | null>(null)
  const tabSent = useRef(false)
  const [popupBlocked, setPopupBlocked] = useState(false)
  // The sign-in seen running here. One that ended before this card was shown is old news.
  const watched = useRef<string | undefined>(undefined)
  const card = useRef<HTMLDivElement>(null)
  const labelInput = useRef<HTMLInputElement>(null)
  const prompted = useRef<string | undefined>(undefined)

  const { data: info } = useQuery({
    queryKey: claudeLoginKey,
    queryFn: getClaudeLogin,
    refetchInterval: q => (loginActive(q.state.data?.login) ? 1000 : false),
    // The sign-in tab hides this one while it is open, and only these polls
    // point that tab at the sign-in page and report the result.
    refetchIntervalInBackground: true,
    refetchOnWindowFocus: true,
  })
  const login = info?.login

  useEffect(() => {
    const url = signInURL(login?.url)
    if (login?.state === 'waiting' && url && tab.current && !tabSent.current) {
      tab.current.location.href = url
      tabSent.current = true
    }
    if (loginActive(login)) watched.current = login?.id
    if (!login?.id || loginActive(login) || watched.current !== login.id) return
    watched.current = undefined
    if (login.state === 'succeeded') {
      const { account } = login
      if (account) {
        queryClient.setQueryData<ClaudeAccounts>(claudeAccountsKey, old =>
          old && !old.accounts.some(a => a.id === account.id) ? { ...old, accounts: [...old.accounts, account] } : old,
        )
        onSignedIn?.(account)
      }
      queryClient.invalidateQueries({ queryKey: claudeAccountsKey })
      toast.success(`Signed in: added ${login.account?.label ?? login.label}`)
      setLabel('')
      setEmail('')
    }
    tab.current = null
  }, [login, queryClient, onSignedIn])

  const start = useMutation({
    mutationFn: () => startClaudeLogin(label.trim(), method, email.trim()),
    onSuccess: st => {
      watched.current = st.id
      queryClient.setQueryData<ClaudeLoginInfo>(claudeLoginKey, old => (old ? { ...old, login: st } : old))
      queryClient.invalidateQueries({ queryKey: claudeLoginKey })
    },
    onError: (err: Error) => {
      tab.current?.close()
      tab.current = null
      toast.error(err.message)
    },
  })
  const cancel = useMutation({
    mutationFn: (id: string) => cancelClaudeLogin(id),
    onSettled: () => {
      tab.current?.close()
      tab.current = null
      queryClient.invalidateQueries({ queryKey: claudeLoginKey })
    },
    onError: (err: Error) => toast.error(err.message),
  })

  const available = info && info.mode !== 'unavailable' && !info.error
  const active = loginActive(login)

  useEffect(() => {
    if (!prompt || !info || defaultLabel === undefined || prompted.current === prompt) return
    setLabel(l => l || defaultLabel)
    // After the prefilled label is rendered, so it is selected and easy to replace.
    const frame = requestAnimationFrame(() => {
      prompted.current = prompt
      // scrollIntoView would also scroll the document under the app shell.
      const main = card.current?.closest('main')
      if (main && card.current) main.scrollTop += card.current.getBoundingClientRect().top - main.getBoundingClientRect().top - 16
      if (labelInput.current) {
        labelInput.current.focus({ preventScroll: true })
        labelInput.current.select()
      } else {
        card.current?.focus({ preventScroll: true })
      }
    })
    return () => cancelAnimationFrame(frame)
  }, [prompt, info, defaultLabel])

  return (
    <Card ref={card} tabIndex={-1}>
      <CardHeader>
        <CardTitle>Add a login account</CardTitle>
        <CardDescription>
          Sign in to a Claude subscription, an Anthropic Console account or SSO. ARTEX runs the real claude CLI's sign-in
          into a new account directory and opens Anthropic's sign-in page in a new tab; the page returns to claude
          itself, so ARTEX never sees the login code or token.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {info && !available && <Unavailable info={info} />}
        {available && active && login && (
          <LoginProgress
            login={login}
            host={info.mode === 'sidecar' ? 'docker-host' : 'artex-host'}
            popupBlocked={popupBlocked}
            canceling={cancel.isPending}
            onCancel={() => login.id && cancel.mutate(login.id)}
          />
        )}
        {available && !active && (
          <form
            className="space-y-4"
            onSubmit={e => {
              e.preventDefault()
              // Opened in the click so the browser does not block it; it is
              // pointed at the sign-in page once claude hands over the URL.
              const w = window.open('about:blank', '_blank')
              if (w) w.opener = null
              tab.current = w
              tabSent.current = false
              setPopupBlocked(!w)
              start.mutate()
            }}
          >
            {login?.state === 'failed' && <p className="text-sm text-destructive">Sign-in for {login.label} failed: {login.error}</p>}
            {login?.state === 'canceled' && <p className="text-sm text-muted-foreground">Sign-in for {login.label} was canceled.</p>}
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="login-label">Label</Label>
                <Input ref={labelInput} id="login-label" value={label} onChange={e => setLabel(e.target.value)} maxLength={100} required />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="login-email">Email (optional)</Label>
                <Input id="login-email" type="email" value={email} onChange={e => setEmail(e.target.value)} maxLength={254} />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label>Account type</Label>
              <RadioGroup value={method} onValueChange={v => setMethod(v as ClaudeLoginMethod)} className="flex flex-wrap gap-4">
                {methods.map(m => (
                  <div key={m.value} className="flex items-center gap-2">
                    <RadioGroupItem value={m.value} id={`login-method-${m.value}`} />
                    <Label htmlFor={`login-method-${m.value}`} className="font-normal">
                      {m.label}
                    </Label>
                  </div>
                ))}
              </RadioGroup>
            </div>
            <WhereNote info={info} />
            <Button type="submit" size="sm" disabled={start.isPending}>
              <LogIn />
              {start.isPending ? 'Starting...' : 'Sign in'}
            </Button>
          </form>
        )}
      </CardContent>
    </Card>
  )
}
