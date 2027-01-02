import { toast } from 'sonner'

// Browsers offer navigator.clipboard only over HTTPS and on localhost.
function copyByCommand(text: string): boolean {
  let copied = false
  const onCopy = (e: ClipboardEvent) => {
    e.clipboardData?.setData('text/plain', text)
    e.preventDefault()
    copied = true
  }
  // Some browsers copy only when something is selected. A selection, unlike a
  // focused text field, also works inside a dialog that holds the focus.
  const marker = document.createElement('span')
  marker.textContent = '.'
  marker.style.cssText = 'position:fixed;top:0;opacity:0;user-select:text;-webkit-user-select:text'
  document.body.append(marker)
  window.getSelection()?.selectAllChildren(marker)
  document.addEventListener('copy', onCopy)
  document.execCommand('copy')
  document.removeEventListener('copy', onCopy)
  marker.remove()
  return copied
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    if (copyByCommand(text)) return true
    toast.error('Could not copy', {
      description: 'The browser did not allow it. Select the text and copy it by hand.',
    })
    return false
  }
}
