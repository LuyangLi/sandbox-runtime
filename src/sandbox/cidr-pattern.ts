import { BlockList, isIP } from 'node:net'
import { stripBrackets } from './parent-proxy.js'

export interface ParsedCidr {
  address: string
  prefix: number
  family: 'ipv4' | 'ipv6'
}

/**
 * Parse a CIDR range such as `10.0.0.0/8` or `fd00::/8`.
 *
 * Host bits are allowed (net.BlockList masks them); a bare IP without a
 * prefix is rejected so single-address rules are explicit (`/32`, `/128`).
 */
export function parseCidrPattern(pattern: string): ParsedCidr | undefined {
  const slash = pattern.indexOf('/')
  if (slash <= 0 || slash !== pattern.lastIndexOf('/')) return undefined

  const address = pattern.slice(0, slash)
  const prefixText = pattern.slice(slash + 1)
  if (!/^(0|[1-9]\d*)$/.test(prefixText)) return undefined
  // net.isIP accepts IPv6 zone identifiers; they are host-local scope, not a
  // routable CIDR network range.
  if (address.includes('%')) return undefined

  const family = isIP(address)
  if (family !== 4 && family !== 6) return undefined

  const prefix = Number(prefixText)
  if (prefix > (family === 6 ? 128 : 32)) return undefined

  return {
    address,
    prefix,
    family: family === 6 ? 'ipv6' : 'ipv4',
  }
}

export function isValidCidrPattern(pattern: string): boolean {
  return parseCidrPattern(pattern) !== undefined
}

/**
 * Compile CIDR rules into a matcher for canonicalized host strings.
 *
 * IPv4 and IPv6 rules are kept in separate lists so an IPv6 rule such as
 * `::/0` cannot implicitly authorize IPv4 destinations. IPv4 rules are also
 * registered in an explicit IPv4-mapped IPv6 list rather than relying on
 * BlockList's implicit cross-family lookup (which differs across Node
 * versions), so a destination spelled as `::ffff:10.1.2.3` matches the same
 * rules as its IPv4 form in both allow and deny direction.
 *
 * Invalid entries are skipped; config validation rejects them before startup.
 */
export function createCidrMatcher(
  patterns: readonly string[] | undefined,
): (hostname: string) => boolean {
  if (!patterns || patterns.length === 0) return () => false

  const ipv4Rules = new BlockList()
  const mappedIpv4Rules = new BlockList()
  const ipv6Rules = new BlockList()
  let hasIpv4Rules = false
  let hasIpv6Rules = false

  for (const pattern of patterns ?? []) {
    const parsed = parseCidrPattern(pattern)
    if (!parsed) continue
    try {
      if (parsed.family === 'ipv4') {
        ipv4Rules.addSubnet(parsed.address, parsed.prefix, 'ipv4')
        mappedIpv4Rules.addSubnet(
          `::ffff:${parsed.address}`,
          96 + parsed.prefix,
          'ipv6',
        )
        hasIpv4Rules = true
      } else {
        ipv6Rules.addSubnet(parsed.address, parsed.prefix, 'ipv6')
        hasIpv6Rules = true
      }
    } catch {
      // BlockList rejected a malformed entry; skip it rather than widening
      // the policy.
    }
  }

  return (hostname: string): boolean => {
    const host = stripBrackets(hostname.toLowerCase().replace(/\.$/, ''))
    const family = isIP(host)
    if (family === 4) {
      return hasIpv4Rules && ipv4Rules.check(host, 'ipv4')
    }
    if (family === 6) {
      if (hasIpv6Rules && ipv6Rules.check(host, 'ipv6')) return true
      return hasIpv4Rules && mappedIpv4Rules.check(host, 'ipv6')
    }
    return false
  }
}
