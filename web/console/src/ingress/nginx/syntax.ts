/**
 * 在浏览器内读取有限层级的 Nginx 指令，保留源文件行号。
 * 创建时间：2026-12-15T16:50:20+08:00
 * 版本：0.0.3
 * 作者：xigexb
 */
import type { PublicRouteConfig } from '../public-api'

export type NginxDiagnostic = { line: number; level: 'warning' | 'error'; message: string }
export type NginxCandidate = {
  line: number
  config: Partial<PublicRouteConfig>
  targets: string[]
  diagnostics: NginxDiagnostic[]
}
export type NginxResult = { candidates: NginxCandidate[]; diagnostics: NginxDiagnostic[] }
export type Directive = { name: string; args: string[]; line: number; children?: Directive[] }
export const MAX_NGINX_BYTES = 256 * 1024

/** 超出提示上限后明确阻止应用，避免用户错过被截断的错误。 */
export function report(list: NginxDiagnostic[], line: number, message: string, level: NginxDiagnostic['level'] = 'warning') {
  if (list.length < 100) list.push({ line, message, level })
  else if (list.length === 100) list.push({ line, message: '提示过多，请缩小配置范围后再导入', level: 'error' })
}

/** 仅传递可直接展示的固定提示，错误消息不携带源配置。 */
export class SyntaxIssue extends Error {
  constructor(readonly line: number, message: string) { super(message) }
}

/** 单次扫描保留空引号参数和指令起始行。只生成语法树，不访问文件系统和网络。 */
export function readDirectives(raw: string): Directive[] {
  if (raw.length > MAX_NGINX_BYTES || new TextEncoder().encode(raw).length > MAX_NGINX_BYTES) {
    throw new SyntaxIssue(1, '配置文件不能超过 256 KiB')
  }
  const source = raw.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n')
  const nul = source.indexOf('\0')
  if (nul !== -1) throw new SyntaxIssue(source.slice(0, nul).split('\n').length, '配置含有空字节，请选择 UTF-8 文本文件')
  const root: Directive[] = []
  const scopes: Directive[][] = [root]
  let line = 1
  let start = 1
  let count = 0
  let word: string | null = null
  let quote = ''
  let tokens: string[] = []
  const add = (value: string) => {
    if (word === null && !tokens.length) start = line
    word = (word ?? '') + value
  }
  const flush = () => {
    if (word !== null) tokens.push(word)
    word = null
  }
  for (let i = 0; i < source.length; i++) {
    const ch = source[i]
    if (ch === '\\') {
      const next = source[++i]
      if (!next) throw new SyntaxIssue(line, '配置结尾的转义字符不完整')
      if (next === '\n') line++
      if (next === 'n' || next === 'r' || next === 't') add(next === 'n' ? '\n' : next === 'r' ? '\r' : '\t')
      else add(['\\', "'", '"'].includes(next) ? next : '\\' + next)
    } else if (ch === '$' && source[i + 1] === '{') {
      const end = source.indexOf('}', i + 2)
      if (end < 0 || !/^\w+$/.test(source.slice(i + 2, end))) throw new SyntaxIssue(line, '变量名不完整')
      add('$' + source.slice(i + 2, end))
      i = end
    } else if (quote) {
      if (ch === quote) quote = ''
      else add(ch)
    } else if (ch === '"' || ch === "'") {
      quote = ch
      add('')
    } else if (ch === '#' && word === null) {
      while (i + 1 < source.length && source[i + 1] !== '\n') i++
    } else if (/\s/.test(ch)) {
      flush()
    } else if (';{}'.includes(ch)) {
      flush()
      if (ch === '}') {
        if (tokens.length) throw new SyntaxIssue(start, '右花括号前少了分号')
        if (scopes.length === 1) throw new SyntaxIssue(line, '右花括号没有对应的配置块')
        scopes.pop()
      } else {
        if (!tokens[0]) throw new SyntaxIssue(line, '缺少指令名称')
        if (++count > 4096 || (ch === '{' && scopes.length > 32)) throw new SyntaxIssue(line, '指令过多或嵌套超过 32 层')
        const entry: Directive = { name: tokens[0], args: tokens.slice(1), line: start }
        scopes[scopes.length - 1].push(entry)
        if (ch === '{') scopes.push(entry.children = [])
        tokens = []
      }
    } else add(ch)
    if (ch === '\n') line++
  }
  flush()
  if (quote) throw new SyntaxIssue(start, '引号未闭合')
  if (tokens.length) throw new SyntaxIssue(start, '指令末尾缺少分号')
  if (scopes.length !== 1) throw new SyntaxIssue(line, '配置块缺少右花括号')
  return root
}

/** 数组型指令在当前层出现即覆盖整个父层数组，单值配置也从最近层取值。 */
export function effective(scopes: Directive[][], name: string) {
  for (let i = scopes.length - 1; i >= 0; i--) {
    const entries = scopes[i].filter(node => node.name === name && !node.children)
    if (entries.length) return entries
  }
  return []
}
