import { startTransition, useCallback, useEffect, useLayoutEffect, useRef, useState, type RefObject } from 'react'
import { useQuery } from '@tanstack/react-query'
import { TriangleAlert } from 'lucide-react'
import { useLocation, useNavigate } from 'react-router-dom'
import { toast } from 'sonner'
import { Button } from '../components/ui/button'
import { approvalCount } from './useNavBadges'

export const APPROVAL_TOASTER = 'approvals'

const BUTTON = 'h-11 flex-1 active:opacity-70 motion-reduce:active:not-aria-[haspopup]:translate-y-0'

// Gives the focus back to the page when the toast goes while a keyboard user is in it.
function useFocusReturn(ref: RefObject<HTMLDivElement | null>) {
  useLayoutEffect(() => {
    const li = ref.current?.closest('li')
    let before = document.activeElement
    const track = () => {
      if (!document.activeElement?.closest('[data-sonner-toaster]')) before = document.activeElement
    }
    document.addEventListener('focusin', track)
    return () => {
      document.removeEventListener('focusin', track)
      if (li?.querySelector(':focus-visible') && before instanceof HTMLElement) before.focus({ preventScroll: true })
    }
  }, [ref])
}

// Tells index.css how far the other toasts have to move down.
function useToastHeight(ref: RefObject<HTMLDivElement | null>) {
  useLayoutEffect(() => {
    const root = document.documentElement.style
    const observer = new ResizeObserver(() => root.setProperty('--approval-toast-height', `${ref.current?.offsetHeight ?? 0}px`))
    if (ref.current) observer.observe(ref.current)
    return () => {
      observer.disconnect()
      // The next toast can be up before this one is gone.
      if (!document.querySelector('.approval-toast:not([data-removed=true])')) root.removeProperty('--approval-toast-height')
    }
  }, [ref])
}

function ApprovalToast({ onView, onDismiss }: { onView: () => void; onDismiss: () => void }) {
  const navigate = useNavigate()
  const ref = useRef<HTMLDivElement>(null)
  useFocusReturn(ref)
  useToastHeight(ref)
  return (
    <div
      ref={ref}
      className="rounded-lg border bg-popover p-4 text-popover-foreground shadow-lg"
      // Sonner would send the focus back into this toast each time Tab leaves it.
      onFocus={e => e.stopPropagation()}
      // An open dialog closes on a press outside it.
      onPointerDown={e => e.stopPropagation()}
      // Keeps the focus where the user is working.
      onMouseDown={e => e.preventDefault()}
    >
      <div className="flex gap-3">
        <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-amber-700 dark:text-amber-400" />
        <div className="text-sm">
          <p className="font-medium">A tool call is waiting for your approval</p>
          <p className="text-muted-foreground">It is denied if nobody decides in time.</p>
        </div>
      </div>
      <div className="mt-3 flex gap-2">
        <Button
          className={BUTTON}
          onClick={() => {
            onView()
            navigate('/intercept?tab=approvals')
          }}
        >
          View
        </Button>
        <Button variant="outline" className={BUTTON} onClick={onDismiss}>
          Dismiss
        </Button>
      </div>
    </div>
  )
}

// Shows one toast while calls wait for approval. The function returned undoes
// a dismissal, for a call that came after it. View calls closeOverlays, which
// has to be stable.
export function useApprovalToast(closeOverlays: () => void): () => void {
  const { pathname } = useLocation()
  const { data: count = 0 } = useQuery(approvalCount)
  const [dismissed, setDismissed] = useState(false)
  const last = useRef(0)

  useEffect(() => {
    if (count > last.current) setDismissed(false)
    last.current = count
  }, [count])

  const show =
    count > 0 && !dismissed && pathname !== '/chat' && pathname !== '/intercept' && import.meta.env.MODE !== 'demo'

  useEffect(() => {
    if (!show) return
    const id = toast.custom(
      id => (
        <ApprovalToast
          onView={() => {
            toast.dismiss(id)
            closeOverlays()
          }}
          onDismiss={() => {
            toast.dismiss(id)
            // The whole layout renders again, which must not hold up the exit.
            startTransition(() => setDismissed(true))
          }}
        />
      ),
      {
        toasterId: APPROVAL_TOASTER,
        duration: Infinity,
        dismissible: false,
        className: 'approval-toast w-full rounded-lg',
      },
    )
    return () => {
      toast.dismiss(id)
    }
  }, [show, closeOverlays])

  return useCallback(() => setDismissed(false), [])
}
