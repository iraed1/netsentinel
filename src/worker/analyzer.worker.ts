import { analyzeCapture } from '../analysis/pipeline'
import type { AnalyzeProgress } from '../types'

export interface WorkerRequest {
  buffer: ArrayBuffer
  fileName: string
}

const ctx = globalThis as unknown as {
  onmessage: ((ev: MessageEvent<WorkerRequest>) => void) | null
  postMessage: (msg: unknown) => void
}

ctx.onmessage = (ev) => {
  try {
    const result = analyzeCapture(ev.data.buffer, ev.data.fileName, (progress: AnalyzeProgress) => {
      ctx.postMessage({ type: 'progress', progress })
    })
    ctx.postMessage({ type: 'done', result })
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Analysis failed'
    ctx.postMessage({ type: 'error', message })
  }
}
