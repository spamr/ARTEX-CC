import { ScopeTab } from './Tasks'

export default function Scope() {
  return (
    <div className="space-y-4 p-3 md:p-6">
      <div>
        <h1 className="text-lg font-semibold text-foreground md:text-2xl">Scope</h1>
        <p className="text-sm text-muted-foreground">
          Approve or decline scope entries that agents propose, and manage the enforced engagement scope.
          Entries awaiting approval are not enforced until you approve them.
        </p>
      </div>
      <ScopeTab />
    </div>
  )
}
