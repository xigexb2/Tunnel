export const maxBatchPorts = 2048

/** 将用户输入的端口与连续区间展开为有界、无重复的批次 */
export function parsePorts(input: string): number[] {
  if (!input.trim()) throw new Error('请输入要添加的端口或端口范围')
  const ports = new Set<number>()
  const tokens = input.trim().replace(/\s*-\s*/g, '-').split(/[\s,，]+/)
  for (const token of tokens) {
    const match = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(token)
    if (!match) throw new Error('请输入端口或范围，例如 8080, 9000-9010')
    const first = Number(match[1])
    const last = Number(match[2] ?? match[1])
    if (first < 1 || last < first || last > 65535 || ports.size + last - first + 1 > maxBatchPorts) {
      throw new Error(`仅支持 1 至 65535，每次最多添加 ${maxBatchPorts} 个端口`)
    }
    for (let port = first; port <= last; port += 1) {
      if (ports.has(port)) throw new Error(`端口 ${port} 重复`)
      ports.add(port)
    }
  }
  return [...ports]
}
