import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router-dom'

const checkAuthStatus = vi.hoisted(() => vi.fn())
const login = vi.hoisted(() => vi.fn())
const initAuth = vi.hoisted(() => vi.fn())
vi.mock('../../lib/auth', () => ({ checkAuthStatus, login, initAuth }))

const { default: Login } = await import('../Login')
const { default: Setup } = await import('../Setup')

function renderAt(path: string) {
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="/setup" element={<Setup />} />
        <Route path="/" element={<p>Home</p>} />
      </Routes>
    </MemoryRouter>,
  )
}

beforeEach(() => {
  window.location.hash = ''
  login.mockReset()
  initAuth.mockReset()
})

describe('Login', () => {
  beforeEach(() => checkAuthStatus.mockResolvedValue({ initialized: true, auth_required: true }))

  it('explains a wrong password and puts focus back on the field', async () => {
    const user = userEvent.setup()
    login.mockRejectedValue(new Error('invalid password'))
    renderAt('/login')
    const field = await screen.findByLabelText('Password')
    expect(field).toHaveFocus()

    await user.type(field, 'nope')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Incorrect password. Try again.')
    expect(field).toHaveFocus()
    expect(field).toBeInvalid()
  })

  it('says the server is unreachable when no response arrives', async () => {
    const user = userEvent.setup()
    login.mockRejectedValue(new TypeError('Failed to fetch'))
    renderAt('/login')
    await user.type(await screen.findByLabelText('Password'), 'secret{Enter}')
    expect(await screen.findByRole('alert')).toHaveTextContent('Cannot reach the ARTEX-CC server')
  })

  it('shows and hides what was typed', async () => {
    const user = userEvent.setup()
    renderAt('/login')
    const field = await screen.findByLabelText('Password')
    expect(field).toHaveAttribute('type', 'password')
    await user.click(screen.getByRole('button', { name: 'Show characters' }))
    expect(field).toHaveAttribute('type', 'text')
    await user.click(screen.getByRole('button', { name: 'Hide characters' }))
    expect(field).toHaveAttribute('type', 'password')
  })
})

describe('Setup', () => {
  beforeEach(() => checkAuthStatus.mockResolvedValue({ initialized: false, auth_required: true }))

  it('does not submit passwords that differ, and says so', async () => {
    const user = userEvent.setup()
    renderAt('/setup')
    await user.type(await screen.findByLabelText('Setup token'), 'tok')
    await user.type(screen.getByLabelText('Password'), 'longenough')
    await user.type(screen.getByLabelText('Confirm password'), 'longenouhg{Enter}')
    expect(screen.getByText('The passwords do not match.')).toBeInTheDocument()
    expect(initAuth).not.toHaveBeenCalled()

    await user.clear(screen.getByLabelText('Confirm password'))
    await user.type(screen.getByLabelText('Confirm password'), 'longenough{Enter}')
    expect(initAuth).toHaveBeenCalledWith('longenough', 'tok')
    expect(await screen.findByText('Home')).toBeInTheDocument()
  })

  it('starts on the password when the link carried the token', async () => {
    window.location.hash = '#token=abc'
    renderAt('/setup')
    expect(await screen.findByLabelText('Setup token')).toHaveValue('abc')
    expect(screen.getByLabelText('Password')).toHaveFocus()
  })

  it('says login is off instead of showing a form that cannot work', async () => {
    const user = userEvent.setup()
    checkAuthStatus.mockResolvedValue({ initialized: false, auth_required: false })
    renderAt('/setup')
    expect(await screen.findByRole('heading', { name: 'Login is off' })).toBeInTheDocument()
    expect(screen.getByText(/restart it with --auth/)).toBeInTheDocument()
    expect(screen.queryByLabelText('Password')).not.toBeInTheDocument()

    await user.click(screen.getByRole('link', { name: 'Go to the Dashboard' }))
    expect(await screen.findByText('Home')).toBeInTheDocument()
  })
})
