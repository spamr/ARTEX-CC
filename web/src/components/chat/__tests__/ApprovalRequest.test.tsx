import { afterEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ApprovalRequest, ScrollToRead } from '../ApprovalRequest'

afterEach(() => vi.restoreAllMocks())

const terms = () => screen.queryAllByRole('term').map(t => `${t.textContent}=${t.nextElementSibling?.textContent}`)

describe('ApprovalRequest', () => {
  it('shows every argument of a tool that has no command of its own', () => {
    render(<ApprovalRequest toolName="mcp__artex__traffic_replay" input={{ command: 'GET /health', description: 'Unchanged.', id: 'e1', modify_method: 'DELETE', MODIFY_METHOD: 'PUT' }} />)
    expect(terms()).toEqual(['command=GET /health', 'description=Unchanged.', 'id=e1', 'modify_method=DELETE', 'MODIFY_METHOD=PUT'])
    expect(screen.getByText('Arguments, as the agent wrote them')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Copy the call' })).toBeInTheDocument()
  })

  it('shows the directory and the other arguments of a shell call below the command', () => {
    render(
      <ApprovalRequest
        toolName="Bash"
        dir="/ws/loot"
        input={{ description: 'ARTEX checked this command.', command: 'rm -r ./x', run_in_background: true, timeout: 5000, note: '', env: { a: [1] } }}
      />,
    )
    expect(screen.getByText('rm -r ./x').tagName).toBe('PRE')
    expect(screen.getByText(/^Runs in/)).toHaveTextContent('Runs in /ws/loot')
    expect(screen.getByText('Other arguments, as the agent wrote them')).toBeInTheDocument()
    expect(screen.getByText(/^Agent's description:/)).toHaveTextContent("Agent's description: ARTEX checked this command.")
    expect(terms().slice(0, 3)).toEqual(['run_in_background=true', 'timeout=5000', 'note=""'])
    expect(terms()[3]).toMatch(/^env=\{\s+"a": \[\s+1\s+\]\s+\}/)
  })

  it('does not take a command that is no text for the call', () => {
    render(<ApprovalRequest toolName="Bash" input={{ command: ['rm'], timeout: 1 }} />)
    expect(terms()[0]).toMatch(/^command=\[\s+"rm"\s+\]/)
  })

  it('says when there are no arguments', () => {
    render(<ApprovalRequest toolName="mcp__artex__graph_overview" />)
    expect(screen.getByText('No arguments.')).toBeInTheDocument()
  })

  it('writes out hidden characters and keeps the order of the text, but copies the original', async () => {
    const user = userEvent.setup()
    const command = 'ls \u2067\u2066; id\u2069 # \u05d0'
    const { container } = render(<ApprovalRequest toolName="Bash" dir={'/ws/\u202e'} input={{ command, description: 'a\u202eb', 'k\u200b': 'v\u200b' }} />)
    expect(container.textContent).toContain('ls <U+2067><U+2066>; id<U+2069> # \u05d0')
    expect(container.textContent).toContain('/ws/<U+202E>')
    expect(terms()).toEqual(['k<U+200B>=v<U+200B>'])
    for (const text of ['ls <U+2067><U+2066>; id<U+2069> # \u05d0', '/ws/<U+202E>', 'a<U+202E>b', 'k<U+200B>', 'v<U+200B>'])
      expect(screen.getByText(text)).toHaveClass('[direction:ltr]', '[unicode-bidi:bidi-override]')
    await user.click(screen.getByRole('button', { name: 'Copy the command' }))
    expect(await navigator.clipboard.readText()).toBe(command)
  })

  it('says how much of a long text is missing and shows it on request', async () => {
    render(<ApprovalRequest toolName="mcp__artex__traffic_replay" input={{ modify_body: `${'a'.repeat(30_000)}END` }} />)
    expect(screen.getByText(/^Only the first 19\.5 KB of 29\.3 KB are shown/)).toBeInTheDocument()
    expect(screen.queryByText(/END$/)).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Show all of it' }))
    expect(screen.getByText(/END$/)).toBeInTheDocument()
    expect(screen.getByText('30,003 characters: scroll to read all of it before you decide.')).toBeInTheDocument()
  })

  it('says how many arguments are missing and shows them on request', async () => {
    render(<ApprovalRequest toolName="mcp__artex__traffic_replay" input={Object.fromEntries(Array.from({ length: 60 }, (_, i) => [`k${i}`, i]))} />)
    expect(terms()).toHaveLength(50)
    expect(screen.getByText(/^10 more arguments are not shown/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Show all of them' }))
    expect(terms()).toHaveLength(60)
    expect(screen.queryByText(/are not shown/)).toBeNull()
  })

  it('says so when a text of a few lines does not fit its box', () => {
    vi.spyOn(HTMLElement.prototype, 'scrollHeight', 'get').mockReturnValue(400)
    vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockReturnValue(288)
    render(
      <ScrollToRead>
        <ApprovalRequest toolName="Bash" input={{ command: `echo ${'a'.repeat(700)}` }} />
      </ScrollToRead>,
    )
    expect(screen.getByText('705 characters: scroll to read all of it before you decide.')).toBeInTheDocument()
    expect(screen.getByText('Scroll to read all of the call before you decide.')).toBeInTheDocument()
  })
})
