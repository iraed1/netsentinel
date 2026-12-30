import { describe, expect, it } from 'vitest'
import { parseHttp } from '../src/parse/http'
import { ascii } from '../src/capture/writer'
import { stringEntropy } from '../src/lib/bytes'

describe('HTTP and entropy helpers', () => {
  it('parses a GET request with Host and Basic auth', () => {
    const raw = ascii('GET /login HTTP/1.1\r\nHost: intranet.local\r\nAuthorization: Basic YWRtaW46cHc=\r\n\r\n')
    const http = parseHttp(raw)
    expect(http?.kind).toBe('request')
    expect(http?.host).toBe('intranet.local')
    expect(http?.authorization?.startsWith('Basic ')).toBe(true)
  })

  it('gives high entropy to random-looking labels', () => {
    expect(stringEntropy('aaaaaaaaaa')).toBeLessThan(0.1)
    expect(stringEntropy('k3n9xq2p0w7m')).toBeGreaterThan(3)
  })
})
