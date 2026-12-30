import { useEffect, useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Check } from 'lucide-react'
import { AuthChecking, AuthError, AuthShell } from '../components/AuthShell'
import { PasswordInput } from '../components/PasswordInput'
import { Button } from '../components/ui/button'
import { Input } from '../components/ui/input'
import { Label } from '../components/ui/label'
import { Spinner } from '../components/ui/spinner'
import { checkAuthStatus, initAuth } from '../lib/auth'
import { authErrorText, SERVER_UNREACHABLE } from '../lib/authError'
import { cn } from '../lib/utils'

const MIN_LENGTH = 8

// The startup banner links to /setup#token=<token>; a fragment never reaches the server.
function tokenFromHash(): string {
  return new URLSearchParams(window.location.hash.slice(1)).get('token') ?? ''
}

export default function Setup() {
  const navigate = useNavigate()
  const [linkToken] = useState(tokenFromHash)
  const [setupToken, setSetupToken] = useState(linkToken)
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [checking, setChecking] = useState(true)
  const [loginOff, setLoginOff] = useState(false)
  const [confirmLeft, setConfirmLeft] = useState(false)
  const longEnough = password.length >= MIN_LENGTH
  const mismatch = confirmLeft && confirm !== '' && confirm !== password

  useEffect(() => {
    if (window.location.hash) window.history.replaceState(null, '', window.location.pathname + window.location.search)
  }, [])

  useEffect(() => {
    checkAuthStatus()
      .then(({ initialized, auth_required }) => {
        if (!auth_required) setLoginOff(true)
        else if (initialized) navigate('/login', { replace: true })
      })
      .catch(() => setError(SERVER_UNREACHABLE))
      .finally(() => setChecking(false))
  }, [navigate])

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    if (password !== confirm) {
      setConfirmLeft(true)
      return
    }
    setLoading(true)
    setError('')
    try {
      await initAuth(password, setupToken.trim())
      navigate('/', { replace: true })
    } catch (err) {
      setError(authErrorText(err))
      setLoading(false)
    }
  }

  if (checking) return <AuthChecking label="Checking setup status" />

  if (loginOff) {
    return (
      <AuthShell title="Login is off" description="This server does not ask for a password. To require one, restart it with --auth; it then prints how to log in.">
        <Button className="h-10 w-full" asChild>
          <Link to="/">Go to the Dashboard</Link>
        </Button>
      </AuthShell>
    )
  }

  return (
    <AuthShell title="Set a password" description="Choose a password to protect this ARTEX-CC instance.">
      <form onSubmit={handleSubmit} className="flex flex-col gap-4">
        <div className="space-y-1.5">
          <Label htmlFor="setup-token">Setup token</Label>
          <Input
            id="setup-token"
            value={setupToken}
            onChange={e => setSetupToken(e.target.value)}
            aria-describedby="setup-token-hint"
            className="h-10 font-mono"
            autoFocus={!linkToken}
            autoComplete="off"
            spellCheck={false}
          />
          <p id="setup-token-hint" className="text-xs text-muted-foreground">
            Printed in the server logs at startup. For Docker, run <code className="break-words text-foreground">docker compose exec artex artex-cc web-info --data /app/data</code>.
          </p>
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="password">Password</Label>
          <PasswordInput
            id="password"
            value={password}
            onChange={e => setPassword(e.target.value)}
            className="h-10"
            autoFocus={!!linkToken}
            autoComplete="new-password"
            aria-describedby="password-hint"
          />
          <p
            id="password-hint"
            className={cn('flex items-center gap-1 text-xs text-muted-foreground', longEnough && 'text-emerald-700 dark:text-emerald-400')}
          >
            {longEnough && <Check className="size-3" />}
            At least {MIN_LENGTH} characters
          </p>
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="confirm">Confirm password</Label>
          <PasswordInput
            id="confirm"
            value={confirm}
            onChange={e => setConfirm(e.target.value)}
            onBlur={() => setConfirmLeft(true)}
            className="h-10"
            autoComplete="new-password"
            aria-invalid={mismatch || undefined}
            aria-describedby={mismatch ? 'confirm-error' : undefined}
          />
          {mismatch && <p id="confirm-error" className="text-xs text-red-700 dark:text-red-300">The passwords do not match.</p>}
        </div>
        {error && <AuthError id="setup-error">{error}</AuthError>}
        <Button type="submit" className="h-10 w-full" disabled={loading || !setupToken.trim() || !longEnough || !confirm || mismatch}>
          {loading && <Spinner aria-hidden="true" />}
          {loading ? 'Saving' : 'Set password'}
        </Button>
      </form>
    </AuthShell>
  )
}
