import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FileText, Plus, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { deleteSkill, getSkills, saveSkill, type Skill } from '../lib/api/tools'
import { EmptyState, ErrorNotice } from '../components/DataStates'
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
import { Button } from '../components/ui/button'
import { Input } from '../components/ui/input'
import { Label } from '../components/ui/label'
import { Skeleton } from '../components/ui/skeleton'
import { Textarea } from '../components/ui/textarea'
import { Badge } from '../components/ui/badge'
import { cn } from '../lib/utils'

interface Draft {
  name: string
  description: string
  content: string
  isNew: boolean
}

const emptyDraft: Draft = { name: '', description: '', content: '', isNew: true }

export default function Skills() {
  const queryClient = useQueryClient()
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['skills'], queryFn: getSkills })
  const [draft, setDraft] = useState<Draft | null>(null)
  const [confirmDelete, setConfirmDelete] = useState(false)

  const select = (s: Skill) =>
    setDraft({ name: s.name, description: s.description, content: s.content, isNew: false })

  const save = useMutation({
    mutationFn: (d: Draft) => saveSkill(d.name.trim(), { description: d.description, content: d.content }, d.isNew),
    onSuccess: s => {
      queryClient.invalidateQueries({ queryKey: ['skills'] })
      toast.success('Skill saved')
      select(s)
    },
    onError: (err: Error) => toast.error(err.message),
  })

  const remove = useMutation({
    mutationFn: (name: string) => deleteSkill(name),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['skills'] })
      toast.success('Skill deleted')
      setDraft(null)
    },
    onError: (err: Error) => toast.error(err.message),
    onSettled: () => setConfirmDelete(false),
  })

  return (
    <div className="grid gap-4 md:grid-cols-[16rem_1fr]">
      <div className="space-y-2">
        <Button size="sm" className="w-full" onClick={() => setDraft(emptyDraft)}>
          <Plus /> New skill
        </Button>
        {error && <ErrorNotice what="skills" error={error} stale={!!data} onRetry={() => refetch()} />}
        {isLoading ? (
          <Skeleton role="status" aria-label="Loading skills" className="h-24 rounded-lg" />
        ) : data && data.length === 0 ? (
          <p className="text-sm text-muted-foreground">No skills yet.</p>
        ) : data && (
          <ul className="overflow-hidden rounded-lg border border-border bg-card divide-y divide-border">
            {data.map(s => (
              <li key={s.name}>
                <button
                  type="button"
                  onClick={() => select(s)}
                  aria-current={draft?.name === s.name && !draft.isNew ? 'true' : undefined}
                  className={cn(
                    'flex w-full items-start gap-2 px-3 py-2 text-left text-xs transition-colors duration-150 -outline-offset-2 hover:bg-muted/50',
                    draft?.name === s.name && !draft.isNew && 'bg-muted shadow-[inset_3px_0_0_var(--primary)] hover:bg-muted',
                  )}
                >
                  <FileText className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" />
                  <span className="min-w-0">
                    <span className="block truncate font-mono">{s.name}</span>
                    {s.description && <span className="block truncate text-muted-foreground">{s.description}</span>}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>

      {draft ? (
        <form
          className="min-w-0 space-y-4 rounded-lg border border-border bg-card p-4"
          onSubmit={e => {
            e.preventDefault()
            save.mutate(draft)
          }}
        >
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-medium">{draft.isNew ? 'New skill' : 'Edit skill'}</h2>
            {!draft.isNew && <Badge variant="outline">{draft.name}</Badge>}
          </div>
          {draft.isNew && (
            <div className="space-y-1.5">
              <Label htmlFor="skill-name">Name</Label>
              <Input
                id="skill-name"
                value={draft.name}
                onChange={e => setDraft({ ...draft, name: e.target.value })}
                placeholder="web-recon"
                pattern="[a-z0-9]+(-[a-z0-9]+)*"
                title="Lowercase letters, digits, and hyphens"
                required
              />
            </div>
          )}
          <div className="space-y-1.5">
            <Label htmlFor="skill-description">Description</Label>
            <Input
              id="skill-description"
              value={draft.description}
              onChange={e => setDraft({ ...draft, description: e.target.value })}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="skill-content">Content</Label>
            <Textarea
              id="skill-content"
              value={draft.content}
              onChange={e => setDraft({ ...draft, content: e.target.value })}
              className="min-h-[320px] font-mono text-xs"
            />
          </div>
          <div className="flex justify-between">
            {draft.isNew ? (
              <span />
            ) : (
              <Button
                type="button"
                variant="destructive"
                disabled={remove.isPending}
                onClick={() => setConfirmDelete(true)}
              >
                <Trash2 /> Delete
              </Button>
            )}
            <Button type="submit" disabled={save.isPending}>
              Save
            </Button>
          </div>
        </form>
      ) : (
        <EmptyState
          icon={FileText}
          title="No skill selected"
          description="Pick a skill to view or edit it, or create a new one."
          className="border max-md:hidden"
        />
      )}

      <AlertDialog open={confirmDelete} onOpenChange={setConfirmDelete}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete {draft?.name}?</AlertDialogTitle>
            <AlertDialogDescription>This removes the skill file permanently.</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction variant="destructive" disabled={remove.isPending} onClick={() => draft && remove.mutate(draft.name)}>
              Delete
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
