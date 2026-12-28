import { describe, test, expect } from 'bun:test'
import { SandboxRuntimeConfigSchema } from '../src/sandbox/sandbox-config.js'

const base = {
  network: {
    allowedDomains: [],
    deniedDomains: [],
  },
  filesystem: {
    denyRead: [],
    allowWrite: [],
    denyWrite: [],
  },
}

function withNetwork(network: Record<string, unknown>) {
  return SandboxRuntimeConfigSchema.safeParse({
    ...base,
    network: { ...base.network, ...network },
  })
}

describe('CIDR config validation', () => {
  test('accepts valid allowedCidrs and deniedCidrs', () => {
    const result = withNetwork({
      allowedCidrs: ['10.0.0.0/8', '192.168.1.0/24', 'fd00::/8'],
      deniedCidrs: ['169.254.169.254/32', '::1/128'],
    })
    expect(result.success).toBe(true)
    if (result.success) {
      expect(result.data.network.allowedCidrs).toEqual([
        '10.0.0.0/8',
        '192.168.1.0/24',
        'fd00::/8',
      ])
      expect(result.data.network.deniedCidrs).toEqual([
        '169.254.169.254/32',
        '::1/128',
      ])
    }
  })

  test('is optional', () => {
    const result = withNetwork({})
    expect(result.success).toBe(true)
    if (result.success) {
      expect(result.data.network.allowedCidrs).toBeUndefined()
      expect(result.data.network.deniedCidrs).toBeUndefined()
    }
  })

  test('rejects invalid allowedCidrs entries', () => {
    for (const pattern of [
      '10.0.0.0',
      '10.0.0.0/33',
      'fd00::/129',
      'example.com/8',
    ]) {
      expect(withNetwork({ allowedCidrs: [pattern] }).success).toBe(false)
    }
  })

  test('rejects invalid deniedCidrs entries', () => {
    for (const pattern of ['10.0.0.0', '::1/129', '10.0.0.0/abc']) {
      expect(withNetwork({ deniedCidrs: [pattern] }).success).toBe(false)
    }
  })
})
