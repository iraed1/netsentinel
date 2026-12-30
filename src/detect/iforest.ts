export interface IsolationForest {
  score(sample: number[]): number
}

interface Node {
  size: number
  feature?: number
  split?: number
  left?: Node
  right?: Node
}

export function trainIsolationForest(
  data: number[][],
  trees = 80,
  sampleSize = 256,
  seed = 1337,
): IsolationForest {
  if (!data.length) {
    return { score: () => 0 }
  }
  const rng = mulberry32(seed)
  const n = data.length
  const psi = Math.min(sampleSize, n)
  const maxDepth = Math.ceil(Math.log2(Math.max(psi, 2)))
  const forest: Node[] = []
  for (let t = 0; t < trees; t++) {
    const sample = subsample(data, psi, rng)
    forest.push(buildTree(sample, 0, maxDepth, rng))
  }
  const c = cFactor(psi)
  return {
    score(sample: number[]): number {
      let path = 0
      for (const tree of forest) path += pathLength(sample, tree, 0)
      const avg = path / forest.length
      return 2 ** (-avg / c)
    },
  }
}

function buildTree(data: number[][], depth: number, maxDepth: number, rng: () => number): Node {
  if (depth >= maxDepth || data.length <= 1) return { size: data.length }
  const dims = data[0]!.length
  const feature = Math.floor(rng() * dims)
  let min = Infinity
  let max = -Infinity
  for (const row of data) {
    const v = row[feature]!
    if (v < min) min = v
    if (v > max) max = v
  }
  if (min === max) return { size: data.length }
  const split = min + rng() * (max - min)
  const left: number[][] = []
  const right: number[][] = []
  for (const row of data) {
    if (row[feature]! < split) left.push(row)
    else right.push(row)
  }
  if (!left.length || !right.length) return { size: data.length }
  return {
    size: data.length,
    feature,
    split,
    left: buildTree(left, depth + 1, maxDepth, rng),
    right: buildTree(right, depth + 1, maxDepth, rng),
  }
}

function pathLength(sample: number[], node: Node, depth: number): number {
  if (node.feature === undefined || !node.left || !node.right) {
    return depth + cFactor(node.size)
  }
  if (sample[node.feature]! < node.split!) return pathLength(sample, node.left, depth + 1)
  return pathLength(sample, node.right, depth + 1)
}

function cFactor(n: number): number {
  if (n <= 1) return 0
  if (n === 2) return 1
  return 2 * (Math.log(n - 1) + 0.5772156649) - (2 * (n - 1)) / n
}

function subsample(data: number[][], k: number, rng: () => number): number[][] {
  if (data.length <= k) return data.slice()
  const copy = data.slice()
  for (let i = 0; i < k; i++) {
    const j = i + Math.floor(rng() * (copy.length - i))
    const tmp = copy[i]!
    copy[i] = copy[j]!
    copy[j] = tmp
  }
  return copy.slice(0, k)
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a |= 0
    a = (a + 0x6d2b79f5) | 0
    let t = Math.imul(a ^ (a >>> 15), 1 | a)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

export function zscoreNormalize(rows: number[][]): number[][] {
  if (!rows.length) return rows
  const dims = rows[0]!.length
  const mean = Array(dims).fill(0)
  const std = Array(dims).fill(0)
  for (const row of rows) {
    for (let i = 0; i < dims; i++) mean[i] += row[i]!
  }
  for (let i = 0; i < dims; i++) mean[i] /= rows.length
  for (const row of rows) {
    for (let i = 0; i < dims; i++) std[i] += (row[i]! - mean[i]!) ** 2
  }
  for (let i = 0; i < dims; i++) std[i] = Math.sqrt(std[i]! / rows.length) || 1
  return rows.map((row) => row.map((v, i) => (v - mean[i]!) / std[i]!))
}
