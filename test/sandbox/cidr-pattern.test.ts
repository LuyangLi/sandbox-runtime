import { describe, test, expect } from 'bun:test'
import {
  createCidrMatcher,
  isValidCidrPattern,
  parseCidrPattern,
} from '../../src/sandbox/cidr-pattern.js'

describe('parseCidrPattern', () => {
  test('parses IPv4 and IPv6 ranges', () => {
    expect(parseCidrPattern('10.0.0.0/8')).toEqual({
      address: '10.0.0.0',
      prefix: 8,
      family: 'ipv4',
    })
    expect(parseCidrPattern('192.168.1.42/24')).toEqual({
      address: '192.168.1.42',
      prefix: 24,
      family: 'ipv4',
    })
    expect(parseCidrPattern('fd12:3456::/32')).toEqual({
      address: 'fd12:3456::',
      prefix: 32,
      family: 'ipv6',
    })
    expect(parseCidrPattern('::1/128')?.family).toBe('ipv6')
    expect(parseCidrPattern('0.0.0.0/0')?.family).toBe('ipv4')
  })

  test('accepts host bits (BlockList masks them)', () => {
    const matcher = createCidrMatcher(['192.168.1.42/24'])
    expect(matcher('192.168.1.0')).toBe(true)
    expect(matcher('192.168.1.255')).toBe(true)
    expect(matcher('192.168.2.0')).toBe(false)
  })

  test('rejects malformed patterns', () => {
    const invalid = [
      '',
      '10.0.0.0',
      '10.0.0.0/',
      '/8',
      '10.0.0.0/33',
      '10.0.0.0/-1',
      '10.0.0.0/abc',
      '10.0.0.0/8/8',
      '10.0.0.0/08',
      'example.com/8',
      '::1/129',
      '::1/',
      'fe80::1%eth0/64',
      ' 10.0.0.0/8',
      '10.0.0.0/8 ',
    ]
    for (const pattern of invalid) {
      expect(parseCidrPattern(pattern)).toBeUndefined()
      expect(isValidCidrPattern(pattern)).toBe(false)
    }
  })
})

describe('createCidrMatcher', () => {
  test('matches IPv4 ranges and boundaries', () => {
    const matches = createCidrMatcher(['10.0.0.0/8', '192.168.1.0/24'])
    expect(matches('10.0.0.0')).toBe(true)
    expect(matches('10.255.255.255')).toBe(true)
    expect(matches('192.168.1.200')).toBe(true)
    expect(matches('11.0.0.1')).toBe(false)
    expect(matches('192.168.2.1')).toBe(false)
  })

  test('matches IPv6 ranges', () => {
    const matches = createCidrMatcher(['fd12:3456::/32', 'fe80::/10'])
    expect(matches('fd12:3456::1')).toBe(true)
    expect(matches('FD12:3456:0:0:0:0:0:1')).toBe(true)
    expect(matches('fd12:3457::1')).toBe(false)
    expect(matches('fe80::1')).toBe(true)
    expect(matches('2001:db8::1')).toBe(false)
  })

  test('matches IPv4-mapped IPv6 against IPv4 rules', () => {
    const allow = createCidrMatcher(['10.0.0.0/8'])
    expect(allow('::ffff:10.1.2.3')).toBe(true)
    expect(allow('::ffff:a01:203')).toBe(true)
    expect(allow('::ffff:11.1.2.3')).toBe(false)

    const deny = createCidrMatcher(['10.1.2.3/32'])
    expect(deny('::ffff:10.1.2.3')).toBe(true)
    expect(deny('::ffff:10.1.2.4')).toBe(false)
  })

  test('IPv6 rules do not match IPv4 destinations and vice versa', () => {
    const v6Only = createCidrMatcher(['::/0'])
    expect(v6Only('1.2.3.4')).toBe(false)
    const v4Only = createCidrMatcher(['0.0.0.0/0'])
    expect(v4Only('2001:db8::1')).toBe(false)
    expect(v4Only('::ffff:1.2.3.4')).toBe(true)
  })

  test('does not match hostnames or non-IP strings', () => {
    const matches = createCidrMatcher(['10.0.0.0/8', '::/0'])
    expect(matches('example.com')).toBe(false)
    expect(matches('10.0.0.1.example.com')).toBe(false)
    expect(matches('[10.0.0.1]')).toBe(true)
    expect(matches('[::1]')).toBe(true)
  })

  test('/0 matches the whole family', () => {
    const v4 = createCidrMatcher(['0.0.0.0/0'])
    expect(v4('1.2.3.4')).toBe(true)
    expect(v4('::1')).toBe(false)
    const v6 = createCidrMatcher(['::/0'])
    expect(v6('2001:db8::1')).toBe(true)
    expect(v6('1.2.3.4')).toBe(false)
  })

  test('empty, invalid, or undefined rules match nothing', () => {
    for (const patterns of [undefined, [], ['not-a-cidr', '10.0.0.0/99']]) {
      const matches = createCidrMatcher(patterns)
      expect(matches('10.0.0.1')).toBe(false)
      expect(matches('::1')).toBe(false)
    }
  })
})
