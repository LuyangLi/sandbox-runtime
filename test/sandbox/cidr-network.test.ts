import { afterEach, beforeEach, describe, expect, it } from 'bun:test'
import { connect, createServer, type Server, type Socket } from 'node:net'
import { SandboxManager } from '../../src/sandbox/sandbox-manager.js'

function openEchoServer(): Promise<{ server: Server; port: number }> {
  return new Promise((resolve, reject) => {
    const server = createServer(sock => {
      sock.on('data', data => sock.write(data))
    })
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const address = server.address()
      if (!address || typeof address === 'string') {
        reject(new Error('unexpected server address'))
        return
      }
      resolve({ server, port: address.port })
    })
  })
}

function closeServer(server: Server): Promise<void> {
  return new Promise(resolve => server.close(() => resolve()))
}

function proxyConnect(
  proxyPort: number,
  host: string,
  targetPort: number,
  authToken: string | undefined,
): Promise<{ statusCode: number; socket?: Socket }> {
  return new Promise(resolve => {
    const formattedHost = host.includes(':') ? `[${host}]` : host
    const auth = authToken
      ? `Proxy-Authorization: Basic ${Buffer.from(`srt:${authToken}`).toString('base64')}\r\n`
      : ''
    const socket = connect(proxyPort, '127.0.0.1', () => {
      socket.write(
        `CONNECT ${formattedHost}:${targetPort} HTTP/1.1\r\n` +
          `Host: ${formattedHost}:${targetPort}\r\n${auth}\r\n`,
      )
    })
    let data = ''
    socket.on('data', chunk => {
      data += chunk.toString()
      if (!data.includes('\r\n')) return
      const statusMatch = data.match(/HTTP\/1\.\d (\d+)/)
      const statusCode = statusMatch ? parseInt(statusMatch[1]!, 10) : 0
      if (statusCode !== 200) socket.destroy()
      resolve({ statusCode, socket: statusCode === 200 ? socket : undefined })
    })
    socket.on('error', () => resolve({ statusCode: 0 }))
    socket.setTimeout(2000, () => {
      socket.destroy()
      resolve({ statusCode: 0 })
    })
  })
}

const filesystem = { denyRead: [], allowWrite: [], denyWrite: [] }

describe('CIDR network rules through the proxy', () => {
  beforeEach(async () => {
    await SandboxManager.reset()
  })

  afterEach(async () => {
    await SandboxManager.reset()
  })

  it('allows an IP literal matching allowedCidrs without asking', async () => {
    const { server, port: targetPort } = await openEchoServer()
    try {
      let asked = false
      await SandboxManager.initialize(
        {
          network: {
            allowedDomains: [],
            deniedDomains: [],
            allowedCidrs: ['127.0.0.0/8'],
            strictAllowlist: true,
          },
          filesystem,
        },
        async () => {
          asked = true
          return false
        },
      )
      const result = await proxyConnect(
        SandboxManager.getProxyPort()!,
        '127.0.0.1',
        targetPort,
        SandboxManager.getProxyAuthToken(),
      )
      expect(result.statusCode).toBe(200)
      result.socket?.destroy()
      expect(asked).toBe(false)
      expect(SandboxManager.getNetworkRestrictionConfig().allowedCidrs).toEqual(
        ['127.0.0.0/8'],
      )
    } finally {
      await closeServer(server)
    }
  })

  it('blocks IP literals outside allowedCidrs', async () => {
    await SandboxManager.initialize({
      network: {
        allowedDomains: [],
        deniedDomains: [],
        allowedCidrs: ['10.0.0.0/8'],
        strictAllowlist: true,
      },
      filesystem,
    })
    const result = await proxyConnect(
      SandboxManager.getProxyPort()!,
      '127.0.0.1',
      443,
      SandboxManager.getProxyAuthToken(),
    )
    expect(result.statusCode).toBe(403)
  })

  it('deniedCidrs takes precedence over allowedCidrs and allowedDomains', async () => {
    await SandboxManager.initialize({
      network: {
        allowedDomains: ['127.0.0.1'],
        deniedDomains: [],
        allowedCidrs: ['127.0.0.0/8'],
        deniedCidrs: ['127.0.0.1/32'],
        strictAllowlist: true,
      },
      filesystem,
    })
    expect(SandboxManager.getNetworkRestrictionConfig().deniedCidrs).toEqual([
      '127.0.0.1/32',
    ])
    const result = await proxyConnect(
      SandboxManager.getProxyPort()!,
      '127.0.0.1',
      443,
      SandboxManager.getProxyAuthToken(),
    )
    expect(result.statusCode).toBe(403)
  })

  it('applies CIDR denies to canonicalized shorthand IP forms', async () => {
    await SandboxManager.initialize({
      network: {
        allowedDomains: [],
        deniedDomains: [],
        allowedCidrs: ['127.0.0.0/8'],
        deniedCidrs: ['127.0.0.1/32'],
      },
      filesystem,
    })
    const proxyPort = SandboxManager.getProxyPort()!
    const token = SandboxManager.getProxyAuthToken()
    // `2130706433` (inet_aton integer form) canonicalizes to 127.0.0.1.
    expect(
      (await proxyConnect(proxyPort, '2130706433', 443, token)).statusCode,
    ).toBe(403)
    expect(
      (await proxyConnect(proxyPort, '127.1', 443, token)).statusCode,
    ).toBe(403)
  })

  it('live-swaps CIDR rules via updateConfig', async () => {
    const { server, port: targetPort } = await openEchoServer()
    try {
      await SandboxManager.initialize({
        network: {
          allowedDomains: [],
          deniedDomains: [],
          allowedCidrs: [],
        },
        filesystem,
      })
      const proxyPort = SandboxManager.getProxyPort()!
      const token = SandboxManager.getProxyAuthToken()
      expect(
        (await proxyConnect(proxyPort, '127.0.0.1', targetPort, token))
          .statusCode,
      ).toBe(403)

      SandboxManager.updateConfig({
        network: {
          allowedDomains: [],
          deniedDomains: [],
          allowedCidrs: ['127.0.0.0/8'],
        },
        filesystem,
      })
      const allowed = await proxyConnect(
        proxyPort,
        '127.0.0.1',
        targetPort,
        token,
      )
      expect(allowed.statusCode).toBe(200)
      allowed.socket?.destroy()

      SandboxManager.updateConfig({
        network: {
          allowedDomains: [],
          deniedDomains: [],
          allowedCidrs: [],
          deniedCidrs: ['127.0.0.0/8'],
        },
        filesystem,
      })
      expect(
        (await proxyConnect(proxyPort, '127.0.0.1', targetPort, token))
          .statusCode,
      ).toBe(403)
    } finally {
      await closeServer(server)
    }
  })
})
