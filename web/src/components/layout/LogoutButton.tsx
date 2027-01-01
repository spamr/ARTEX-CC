import { useMutation, useQuery } from '@tanstack/react-query'
import { LogOut } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '../ui/button'
import { IconTooltip } from './IconTooltip'
import { checkAuthStatus, logout } from '../../lib/auth'

export function LogoutButton() {
  const { data } = useQuery({ queryKey: ['auth-status'], queryFn: checkAuthStatus })
  const leave = useMutation({ mutationFn: logout, onError: e => toast.error(`Logging out failed: ${e.message}`) })
  if (!data?.auth_required) return null

  return (
    <IconTooltip label="Log out">
      <Button
        variant="ghost"
        size="icon"
        onClick={() => leave.mutate()}
        disabled={leave.isPending}
        aria-label="Log out"
        className="max-md:size-10"
      >
        <LogOut className="size-4" />
      </Button>
    </IconTooltip>
  )
}
