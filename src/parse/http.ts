import { readLatin1 } from '../lib/bytes'
import type { HttpLayer } from '../types'

const METHODS = ['GET', 'POST', 'PUT', 'HEAD', 'DELETE', 'OPTIONS', 'PATCH', 'CONNECT']

export function parseHttp(payload: Uint8Array): HttpLayer | null {
  if (payload.length < 8) return null
  const text = readLatin1(payload, 0, Math.min(payload.length, 4096))
  const split = text.indexOf('\r\n\r\n')
  const headerText = split >= 0 ? text.slice(0, split) : text
  const lines = headerText.split('\r\n')
  const start = lines[0] ?? ''

  if (start.startsWith('HTTP/')) {
    const m = /^HTTP\/\d\.\d\s+(\d{3})/.exec(start)
    if (!m) return null
    const headers = parseHeaders(lines.slice(1))
    return {
      kind: 'response',
      status: Number(m[1]),
      contentType: headers['content-type'],
      contentLength: headers['content-length'] ? Number(headers['content-length']) : undefined,
      bodyPreview: split >= 0 ? text.slice(split + 4, split + 84) : undefined,
    }
  }

  const method = METHODS.find((m) => start.startsWith(`${m} `))
  if (!method) return null
  const parts = start.split(' ')
  if (parts.length < 2) return null
  const headers = parseHeaders(lines.slice(1))
  return {
    kind: 'request',
    method,
    path: parts[1],
    host: headers.host,
    userAgent: headers['user-agent'],
    authorization: headers.authorization,
    contentType: headers['content-type'],
    contentLength: headers['content-length'] ? Number(headers['content-length']) : undefined,
    bodyPreview: split >= 0 ? text.slice(split + 4, split + 120) : undefined,
  }
}

function parseHeaders(lines: string[]): Record<string, string> {
  const out: Record<string, string> = {}
  for (const line of lines) {
    const i = line.indexOf(':')
    if (i <= 0) continue
    out[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim()
  }
  return out
}

export function parseFtp(payload: Uint8Array): { command?: string; argument?: string; replyCode?: number; text: string } | null {
  if (payload.length < 3) return null
  const text = readLatin1(payload, 0, Math.min(payload.length, 256)).replace(/\r?\n.*$/s, '').trim()
  if (!text) return null
  const reply = /^(\d{3})[\s-]/.exec(text)
  if (reply) return { replyCode: Number(reply[1]), text }
  const cmd = /^([A-Za-z]{3,4})(?:\s+(.*))?$/.exec(text)
  if (!cmd) return null
  return { command: cmd[1]!.toUpperCase(), argument: cmd[2], text }
}
