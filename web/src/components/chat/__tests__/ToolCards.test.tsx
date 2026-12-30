import { expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { ToolRenderer } from '../tools'

function row(tool_name: string, input: Record<string, unknown>) {
  render(
    <MemoryRouter>
      <ToolRenderer event={{ seq: 1, kind: 'tool_use', tool_id: 't1', tool_name, input, time: new Date().toISOString() }} state="waiting" />
    </MemoryRouter>,
  )
  return screen.getByRole('button', { expanded: false })
}

it('names the arguments of an ARTEX tool while closed, and shows all of them open', async () => {
  const closed = row('mcp__artex__traffic_replay', { command: 'GET /health', modify_method: 'DELETE', modify_url: 'http://a/\u202e' })
  expect(closed).toHaveTextContent('Traffic Replaycommand: GET /health, modify_method: DELETE, modify_url: http://a/<U+202E>')
  await userEvent.click(closed)
  const pre = screen.getByText(/"modify_url": "http:\/\/a\/<U\+202E>"/)
  expect(pre).toHaveClass('[direction:ltr]', '[unicode-bidi:bidi-override]')
})

it("labels the agent's description of a shell call and shows its other arguments open", async () => {
  const closed = row('Bash', { command: 'id \u2067', description: `ARTEX checked this. ${'x'.repeat(200)}`, run_in_background: true })
  expect(closed).toHaveTextContent(/Agent: ARTEX checked this\. x{60}\.\.\. ?id <U\+2067>/)
  await userEvent.click(closed)
  expect(screen.getByText('id <U+2067>', { selector: 'pre' })).toHaveClass('[unicode-bidi:bidi-override]')
  expect(screen.getByText(/"run_in_background": true/)).toBeInTheDocument()
})

it('shows what a file tool does beyond the change', async () => {
  await userEvent.click(row('Edit', { file_path: '/ws/a', old_string: 'x\u202e', new_string: 'y', replace_all: true }))
  expect(screen.getByText(/"replace_all": true/)).toBeInTheDocument()
  expect(screen.getByText(/x<U\+202E>/)).toBeInTheDocument()
})
