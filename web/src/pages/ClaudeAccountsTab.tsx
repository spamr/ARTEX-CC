import { useState } from 'react'
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { KeyRound, LogIn, RefreshCw, Server, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import {
  DOCKER_TERMINAL_SIGN_IN,
  HOST_ACCOUNT,
  accountState,
  accountStatus,
  addAPIKeyAccount,
  claudeAccountsKey,
  claudeHostKey,
  getClaudeAccounts,
  getHostClaude,
  hostStatusText,
  newAccountLabel,
  refreshClaudeAccount,
  refreshHostClaude,
  removeClaudeAccount,
  terminalSignIn,
} from '../lib/api/accounts'
import type { ClaudeAccount, SignInState } from '../lib/api/accounts'
import { updateConversation } from '../lib/api/chat'
import { getLLMSettings, llmSettingsKey, updateLLMSettings } from '../lib/api/llm'
import { conversationsKey } from '../hooks/useConversations'
import ClaudeLoginCard from './ClaudeLoginCard'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '../components/ui/card'
import { Input } from '../components/ui/input'
import { Label } from '../components/ui/label'
import { Skeleton } from '../components/ui/skeleton'
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '../components/ui/alert-dialog'

async function getDataDir(): Promise<{ data_dir: string }> {
  const res = await fetch('/api/system')
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`)
  return res.json()
}

const DOT: Record<SignInState, string> = {
  signed_in: 'bg-emerald-500',
  signed_out: 'bg-rose-500',
  unknown: 'bg-muted-foreground',
}

function StatusLine({ state, text, checkedAt }: { state: SignInState; text: string; checkedAt?: string }) {
  return (
    <p className="flex items-start gap-1.5 text-xs text-muted-foreground">
      <span className={`mt-1.5 size-1.5 shrink-0 rounded-full ${DOT[state]}`} />
      <span className="min-w-0 break-words">
        {text}
        {checkedAt && ` · checked ${new Date(checkedAt).toLocaleString()}`}
      </span>
    </p>
  )
}

function UseForNewButton({ id, label }: { id: string; label: string }) {
  const queryClient = useQueryClient()
  const setDefault = useMutation({
    mutationFn: async () => updateLLMSettings({ ...(await getLLMSettings()), default_account: id === HOST_ACCOUNT ? '' : id }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: llmSettingsKey })
      toast.success(`New conversations use ${label}`)
    },
    onError: (err: Error) => toast.error(err.message),
  })
  return (
    <Button variant="ghost" size="sm" disabled={setDefault.isPending} onClick={() => setDefault.mutate()}>
      Use for new conversations
    </Button>
  )
}

function HostRow({ isDefault }: { isDefault: boolean }) {
  const queryClient = useQueryClient()
  const { data: host, error } = useQuery({ queryKey: claudeHostKey, queryFn: getHostClaude, staleTime: 30_000 })
  const refresh = useMutation({
    mutationFn: refreshHostClaude,
    onSuccess: status => queryClient.setQueryData(claudeHostKey, status),
    onError: (err: Error) => toast.error(err.message),
  })
  let text = 'Checking...'
  if (host) text = hostStatusText(host)
  else if (error) text = `Could not check: ${error.message}`
  return (
    <li className="flex flex-col gap-2 rounded-md border border-dashed border-border p-3 sm:flex-row sm:items-center">
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <Server className="size-4 text-muted-foreground" />
          <span className="text-sm font-medium">Host login</span>
          <span className="font-mono text-xs text-muted-foreground">host</span>
          <Badge variant="secondary">Built-in</Badge>
          {isDefault && <Badge variant="outline">Default</Badge>}
        </div>
        <StatusLine state={host?.state ?? 'unknown'} text={text} checkedAt={host?.checked_at} />
      </div>
      <div className="flex flex-wrap gap-2">
        {!isDefault && host?.state === 'signed_in' && <UseForNewButton id={HOST_ACCOUNT} label="the host login" />}
        <Button variant="outline" size="sm" aria-label="Check Host login" disabled={refresh.isPending} onClick={() => refresh.mutate()}>
          <RefreshCw className={refresh.isPending ? 'animate-spin' : undefined} />
          Check
        </Button>
      </div>
    </li>
  )
}

function AccountRow({ account, isDefault, onRemove }: { account: ClaudeAccount; isDefault: boolean; onRemove: () => void }) {
  const queryClient = useQueryClient()
  const refresh = useMutation({
    mutationFn: () => refreshClaudeAccount(account.id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: claudeAccountsKey }),
    onError: (err: Error) => toast.error(err.message),
  })
  return (
    <li className="flex flex-col gap-2 rounded-md border border-border p-3 sm:flex-row sm:items-center">
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          {account.kind === 'api_key' ? <KeyRound className="size-4 text-muted-foreground" /> : <LogIn className="size-4 text-muted-foreground" />}
          <span className="text-sm font-medium">{account.label}</span>
          <span className="font-mono text-xs text-muted-foreground">{account.id}</span>
          <Badge variant="outline">{account.kind === 'api_key' ? 'API key' : 'Login'}</Badge>
          {account.kind === 'api_key' && !account.key_encrypted && <Badge variant="medium">Key in plaintext</Badge>}
          {isDefault && <Badge variant="outline">Default</Badge>}
        </div>
        <StatusLine state={accountState(account)} text={accountStatus(account)} checkedAt={account.checked_at} />
      </div>
      <div className="flex flex-wrap gap-2">
        {!isDefault && accountState(account) === 'signed_in' && <UseForNewButton id={account.id} label={account.label} />}
        <Button variant="outline" size="sm" disabled={refresh.isPending} onClick={() => refresh.mutate()}>
          <RefreshCw className={refresh.isPending ? 'animate-spin' : undefined} />
          Check
        </Button>
        <Button variant="ghost" size="icon-sm" aria-label={`Remove ${account.label}`} onClick={onRemove}>
          <Trash2 />
        </Button>
      </div>
    </li>
  )
}

function AddAPIKeyForm({ encrypted, onAdded }: { encrypted: boolean; onAdded: (account: ClaudeAccount) => void }) {
  const queryClient = useQueryClient()
  const [label, setLabel] = useState('')
  const [apiKey, setAPIKey] = useState('')
  const add = useMutation({
    mutationFn: () => addAPIKeyAccount(label.trim(), apiKey.trim()),
    onSuccess: a => {
      queryClient.invalidateQueries({ queryKey: claudeAccountsKey })
      toast.success(`Added ${a.label}`)
      setLabel('')
      setAPIKey('')
      onAdded(a)
    },
    onError: (err: Error) => toast.error(err.message),
  })
  return (
    <form
      className="space-y-4"
      onSubmit={e => {
        e.preventDefault()
        add.mutate()
      }}
    >
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="space-y-1.5">
          <Label htmlFor="account-label">Label</Label>
          <Input id="account-label" value={label} onChange={e => setLabel(e.target.value)} maxLength={100} required />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="account-key">Console API key</Label>
          <Input
            id="account-key"
            type="password"
            autoComplete="new-password"
            spellCheck={false}
            className="font-mono"
            value={apiKey}
            onChange={e => setAPIKey(e.target.value)}
            required
          />
        </div>
      </div>
      <p className="text-xs text-muted-foreground">
        The key is write-only: it is never shown or sent back.{' '}
        {encrypted
          ? 'It is stored encrypted with ARTEX_CREDENTIAL_KEY.'
          : 'ARTEX_CREDENTIAL_KEY is not set, so it is stored in plaintext in the data directory.'}
      </p>
      <Button type="submit" size="sm" disabled={add.isPending}>
        {add.isPending ? 'Adding...' : 'Add API key account'}
      </Button>
    </form>
  )
}

export default function ClaudeAccountsTab() {
  const queryClient = useQueryClient()
  const { data, isLoading, error, refetch, isFetching } = useQuery({ queryKey: claudeAccountsKey, queryFn: getClaudeAccounts })
  const { data: system } = useQuery({ queryKey: ['system'], queryFn: getDataDir })
  const { data: llmSettings } = useQuery({ queryKey: llmSettingsKey, queryFn: getLLMSettings })
  const defaultAccount = llmSettings && (llmSettings.default_account || HOST_ACCOUNT)
  const [params] = useSearchParams()
  const location = useLocation()
  const navigate = useNavigate()
  const [added, setAdded] = useState<ClaudeAccount | null>(null)
  const [pendingRemove, setPendingRemove] = useState<ClaudeAccount | null>(null)
  const remove = useMutation({
    mutationFn: (id: string) => removeClaudeAccount(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: claudeAccountsKey })
      toast.success('Account removed')
      setPendingRemove(null)
    },
    onError: (err: Error) => {
      toast.error(err.message)
      setPendingRemove(null)
    },
  })
  const dataDir = system?.data_dir || 'DATA_DIR'

  // A sign-in begun from chat goes back there on the new account.
  async function accountAdded(account: ClaudeAccount) {
    if (params.get('from') !== 'chat') {
      setAdded(account)
      return
    }
    const conversation = params.get('c')
    if (conversation) {
      try {
        await updateConversation(conversation, { account_id: account.id })
        await queryClient.invalidateQueries({ queryKey: conversationsKey })
        navigate(`/chat?c=${encodeURIComponent(conversation)}`, { replace: true })
        return
      } catch (err) {
        toast.error(`The conversation stays on its account: ${(err as Error).message}`)
      }
    }
    navigate(`/chat?account=${encodeURIComponent(account.id)}`, { replace: true })
  }

  return (
    <div className="space-y-4 md:space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>Claude accounts</CardTitle>
          <CardDescription>
            Conversations run as the host login, the server's own, unless they choose one of these accounts when
            they start. Each account keeps its login and transcripts in its own directory under the data directory.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {error && <p className="text-sm text-destructive">Failed to load accounts: {(error as Error).message}</p>}
          <ul className="space-y-2">
            <HostRow isDefault={defaultAccount === HOST_ACCOUNT} />
            {isLoading ? (
              <Skeleton className="h-16 rounded-md" />
            ) : (
              data?.accounts.map(a => (
                <AccountRow key={a.id} account={a} isDefault={defaultAccount === a.id} onRemove={() => setPendingRemove(a)} />
              ))
            )}
          </ul>
          <p className="text-xs text-muted-foreground">
            The status shows the login or key claude has stored. It does not test it with Anthropic.
          </p>
          <p className="text-xs text-muted-foreground">
            Wrap-up still follows usage across the whole engagement, whichever account a conversation uses. Without
            the executor privilege drop (serve as root on Linux), chat agents' commands can read every account's
            login and key, so accounts separate billing there, not secrets.
          </p>
        </CardContent>
      </Card>

      {added && (
        <div role="status" className="flex animate-in flex-wrap items-center gap-2 rounded-xl border border-border bg-card p-3 text-sm duration-200 fade-in">
          <p className="min-w-0 flex-1">{added.label} is ready to use.</p>
          {defaultAccount !== added.id && <UseForNewButton id={added.id} label={added.label} />}
          <Button size="sm" asChild>
            <Link to={`/chat?account=${encodeURIComponent(added.id)}`}>Start a conversation</Link>
          </Button>
        </div>
      )}

      <ClaudeLoginCard
        dataDir={dataDir}
        prompt={params.has('signin') ? location.key : undefined}
        defaultLabel={isLoading ? undefined : newAccountLabel(data?.accounts ?? [])}
        onSignedIn={accountAdded}
      />

      <Card>
        <CardHeader>
          <CardTitle>Add an API key account</CardTitle>
          <CardDescription>A Console API key, billed to its Console organization.</CardDescription>
        </CardHeader>
        <CardContent>
          <AddAPIKeyForm encrypted={data?.encrypted ?? false} onAdded={accountAdded} />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Sign in from a terminal</CardTitle>
          <CardDescription>
            Run the sign-in yourself in a terminal on the server, attached to the real claude CLI. It adds the same kind
            of account.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="space-y-1.5">
            <Label>Native install</Label>
            <pre className="overflow-x-auto rounded-md bg-muted p-3 font-mono text-xs">{terminalSignIn(dataDir)}</pre>
          </div>
          <div className="space-y-1.5">
            <Label>In Docker</Label>
            <pre className="overflow-x-auto rounded-md bg-muted p-3 font-mono text-xs">{DOCKER_TERMINAL_SIGN_IN}</pre>
          </div>
          <div className="space-y-1.5">
            <Label>In Docker, without pasting a code</Label>
            <pre className="overflow-x-auto rounded-md bg-muted p-3 font-mono text-xs">
              docker compose exec -it claude-login artex-cc claude-account add "Work" --callback-relay --data /app/data
            </pre>
          </div>
          <p className="text-xs text-muted-foreground">
            Add <code className="font-mono">--console</code> for an Anthropic Console account,{' '}
            <code className="font-mono">--sso</code> for SSO, or <code className="font-mono">--email you@example.com</code>{' '}
            to fill in the login page. The first two commands take the code from any browser that opens the address they
            print. The last one needs the claude-login service (<code className="font-mono">COMPOSE_PROFILES=login</code>) and
            a browser on the Docker host. Under Podman, use <code className="font-mono">podman compose exec</code>.
          </p>
          <Button variant="outline" size="sm" disabled={isFetching} onClick={() => refetch()}>
            <RefreshCw className={isFetching ? 'animate-spin' : undefined} />
            Reload accounts
          </Button>
        </CardContent>
      </Card>

      <AlertDialog open={pendingRemove !== null} onOpenChange={o => !o && setPendingRemove(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove {pendingRemove?.label}?</AlertDialogTitle>
            <AlertDialogDescription>
              This signs the account out and deletes its directory, its login and its transcripts. Conversations that
              used it can no longer resume.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={() => pendingRemove && remove.mutate(pendingRemove.id)}>Remove</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
