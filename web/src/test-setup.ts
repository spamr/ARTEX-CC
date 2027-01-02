import '@testing-library/jest-dom/vitest'
import { configure } from '@testing-library/react'

configure({ asyncUtilTimeout: 5000 })

// jsdom has no ResizeObserver. A test that stubs its own takes it away when it
// ends, and an effect of the last render can still run after that.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}
