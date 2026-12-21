import { test, expect, type Page } from '@playwright/test'

const pages: [string, string][] = [
  ['', 'Dashboard'],
  ['chat', 'Recon acme.example'],
  ['graph', 'Graph'],
  ['findings', 'concatenated into a PostgreSQL query'],
  ['traffic', 'api.acme.example'],
  ['activity', 'Reported critical'],
  ['assets', 'portal.acme.example'],
  ['coverage', 'Coverage'],
  ['credentials', 'svc-backup@acme.example'],
  ['report', 'Weak password on svc-backup service account'],
  ['tasks', 'Obtain domain admin'],
  ['scope', '203.0.113.0/24'],
  ['commands', 'subfinder'],
  ['usage', 'API authorization testing'],
  ['workspace', 'scope.txt'],
  ['agents', 'Pentest Lead'],
  ['mcp-servers', 'artex'],
  ['tools', 'insert_assets'],
  ['intercept', 'Require approval for high-risk shell commands'],
  ['logs', 'skipping stored scope rule'],
  ['search?q=acme', 'portal.acme.example'],
  ['settings', 'Settings'],
]

function watch(page: Page) {
  const offsite: string[] = []
  const errors: string[] = []
  page.on('request', req => {
    const url = new URL(req.url())
    if (url.origin !== 'http://localhost:4173' || !url.pathname.startsWith('/demo/')) offsite.push(req.url())
  })
  page.on('pageerror', err => errors.push(err.message))
  page.on('console', msg => {
    if (msg.type() === 'error') errors.push(msg.text())
  })
  return { offsite, errors }
}

for (const [path, text] of pages) {
  test(`/demo/${path} renders from fixtures`, async ({ page }) => {
    const { offsite, errors } = watch(page)
    await page.goto(`/demo/${path}`)
    await expect(page.getByText('Live demo: a fictional, seeded engagement.')).toBeVisible()
    await expect(page.getByText(text).first()).toBeVisible()
    await expect(page.getByText(/Failed to load|Something went wrong/)).toHaveCount(0)
    await page.waitForTimeout(300)
    expect(offsite).toEqual([])
    expect(errors).toEqual([])
  })
}

test('sidebar navigation stays inside /demo', async ({ page }) => {
  const { offsite } = watch(page)
  await page.goto('/demo/')
  await page.locator('aside nav').getByText('Findings', { exact: true }).click()
  await expect(page).toHaveURL(/\/demo\/findings$/)
  await page.getByText('sqli').first().click()
  await expect(page.getByText('proof').first()).toBeVisible()
  await page.keyboard.press('Escape')
  await page.locator('aside nav').getByText('Traffic', { exact: true }).click()
  await page.getByText('/api/v2/search').first().click()
  await expect(page.getByText('pq: syntax error').first()).toBeVisible()
  expect(offsite).toEqual([])
})

test('chat replays a captured conversation', async ({ page }) => {
  await page.goto('/demo/chat')
  await page.getByText('Recon acme.example').click()
  await expect(page.getByText('Recon summary')).toBeVisible()
})

test('dashboard and report label goals by their text', async ({ page }) => {
  await page.goto('/demo/')
  await expect(page.getByText('Demonstrate access to customer PII').first()).toBeVisible()
  await expect(page.getByText('Goal #3')).toHaveCount(0)
  await page.goto('/demo/report')
  await expect(page.getByText('Obtain a foothold on the internal network').first()).toBeVisible()
  await expect(page.getByRole('row', { name: /Goals met \/ total\s*1 \/ 3/ })).toBeVisible()
})

test('dashboard stat cards share one height', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/demo/')
  const cards = page.locator('main .grid').first().locator('[data-slot=card]')
  await expect(cards).toHaveCount(4)
  const heights = await cards.evaluateAll(els => els.map(e => Math.round(e.getBoundingClientRect().height)))
  expect(new Set(heights).size).toBe(1)
})

test('dashboard coverage legend stays within its card', async ({ page }) => {
  await page.setViewportSize({ width: 1100, height: 900 })
  await page.goto('/demo/')
  const card = page.locator('main .grid').first().locator('[data-slot=card]').nth(3)
  await expect(card.getByText('Unexamined: 5')).toBeVisible()
  const overflow = await card.evaluate(c => {
    const right = c.getBoundingClientRect().right
    return [...c.querySelectorAll('*')].some(el => el.getBoundingClientRect().right > right + 0.5)
  })
  expect(overflow).toBe(false)
})

for (const [path, text] of [['usage', 'API authorization testing'], ['findings', 'weak_credentials']]) {
  test(`${path} does not scroll sideways at 1024px`, async ({ page }) => {
    await page.setViewportSize({ width: 1024, height: 900 })
    await page.goto(`/demo/${path}`)
    await expect(page.getByText(text).first()).toBeVisible()
    const overflow = await page.evaluate(() => {
      const main = document.querySelector('main')!
      return [document.documentElement.scrollWidth - document.documentElement.clientWidth, main.scrollWidth - main.clientWidth]
    })
    expect(overflow).toEqual([0, 0])
  })
}

test('usage stat card titles fit their cards', async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 900 })
  await page.goto('/demo/usage')
  const card = page.locator('[data-slot=card]').filter({ hasText: 'Conversations' }).first()
  await expect(card).toBeVisible()
  const fits = await card.evaluate(c => {
    const title = c.querySelector('[data-slot=card-title]')!
    return title.getBoundingClientRect().right <= c.getBoundingClientRect().right
  })
  expect(fits).toBe(true)
})

test('intercept lists the seeded rules and a pending approval', async ({ page }) => {
  await page.goto('/demo/intercept')
  for (const rule of [
    'Require approval for high-risk shell commands',
    'Require approval for shell commands that load untrusted code or data',
    'Block auto-dismissing findings',
    'Allow all ARTEX tools by default',
  ]) {
    await expect(page.getByText(rule, { exact: true })).toBeVisible()
  }
  await page.getByRole('tab', { name: /Approvals/ }).click()
  await expect(page.getByText('1 pending, 0 decided.')).toBeVisible()
  await expect(page.getByText('high risk')).toBeVisible()
})

test('tasks show the scope and hints tabs', async ({ page }) => {
  await page.goto('/demo/tasks')
  await page.getByRole('tab', { name: 'Scope' }).click()
  await expect(page.getByText('Pending approval')).toBeVisible()
  await expect(page.getByText('acme-cdn.example')).toBeVisible()
  await expect(page.getByText('ignored', { exact: true })).toBeVisible()
  await page.getByRole('tab', { name: 'Hints' }).click()
  await expect(page.getByText('VPN appliance is out of scope for exploitation, fingerprint only')).toBeVisible()
  await expect(page.getByText('Added by agents. Planners treat these as suggestions, not operator direction.')).toBeVisible()
  await expect(page.getByText('Consumed', { exact: true })).toHaveCount(2)
})

test('traffic shows attribution tags', async ({ page }) => {
  await page.goto('/demo/traffic')
  await expect(page.getByRole('columnheader', { name: 'Tag' })).toBeVisible()
  await expect(page.getByText('recon-specialist').first()).toBeVisible()
  await expect(page.getByText('invalid', { exact: true })).toBeVisible()
  await page.getByLabel('Tag').selectOption('untagged')
  await expect(page.getByText('1-2 of 2')).toBeVisible()
})

test('chat groups a subagent under its Agent call', async ({ page }) => {
  await page.goto('/demo/chat')
  await page.getByText('Recon acme.example').click()
  const group = page.getByTestId('subagent-group')
  await expect(group).toContainText('recon-specialist')
  await group.getByRole('button').first().click()
  await expect(group.getByText('Enumerate and resolve subdomains')).toBeVisible()
})

test('chat fits main at a tablet width', async ({ page }) => {
  await page.setViewportSize({ width: 768, height: 900 })
  await page.goto('/demo/chat')
  await expect(page.getByText('Start a new conversation')).toBeVisible()
  const overflow = () => page.locator('main').evaluate(m => m.scrollWidth - m.clientWidth)
  expect(await overflow()).toBe(0)
  await page.getByText('Recon acme.example').click()
  await expect(page.getByText('Recon summary')).toBeVisible()
  expect(await overflow()).toBe(0)
})

test('mutations report read-only', async ({ page }) => {
  await page.goto('/demo/tasks')
  await expect(page.getByText('Live demo: a fictional, seeded engagement.')).toBeVisible()
  const res = await page.evaluate(async () => {
    const r = await fetch('/api/hints', { method: 'POST', body: '{}' })
    return { status: r.status, body: await r.json() }
  })
  expect(res).toEqual({ status: 403, body: { error: 'Demo is read-only' } })
})
