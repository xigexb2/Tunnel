/**
 * 限制可导入的 YAML 语法和规模，为路由预览保留源行号。
 * 创建时间：2026-12-15T16:54:00+08:00
 * 版本：0.0.3
 * 作者：xigexb
 */
import { CST, isAlias, isMap, isNode, isScalar, isSeq, Lexer, LineCounter, parseDocument } from 'yaml'
import { MAX_NGINX_BYTES, SyntaxIssue } from './syntax'

export type Fields = Record<string, unknown>

/** 导入与导出共用 UTF-8 字节上限，避免产生无法再导入的文件。 */
function checkSize(source: string) {
  if (source.length > MAX_NGINX_BYTES || new TextEncoder().encode(source).length > MAX_NGINX_BYTES) {
    throw new SyntaxIssue(1, '配置文件不能超过 256 KiB')
  }
}

/** 对语法树生成前的词法开销和流式嵌套设限，忽略引号与块文本内的括号。 */
function checkTokens(source: string) {
  let count = 0
  let flow = 0
  let scalar = false
  for (const token of new Lexer().lex(source)) {
    if (++count > 65536) throw new SyntaxIssue(1, 'YAML 内容过多，请拆分后再导入')
    if (scalar) { scalar = false; continue }
    if (token === CST.SCALAR) scalar = true
    if (token === '[' || token === '{') flow++
    if (token === ']' || token === '}') flow--
    if (flow > 16) throw new SyntaxIssue(1, 'YAML 嵌套不能超过 16 层')
  }
}

/** 接受映射，拒绝数组和标量。 */
export function fields(value: unknown): value is Fields {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

/** 只从单个文档取标量、列表和映射，不执行别名解析或对象合并。 */
export function readYaml(source: string) {
  checkSize(source)
  if (source.includes('\0')) throw new SyntaxIssue(1, '配置含有空字节，请选择 UTF-8 文本')
  checkTokens(source)
  const lines = new LineCounter()
  const document = parseDocument(source, {
    lineCounter: lines, prettyErrors: false, stringKeys: true, uniqueKeys: false,
    schema: 'core', merge: false, resolveKnownTags: false,
  })
  const issue = document.errors[0] ?? document.warnings[0]
  if (issue) throw new SyntaxIssue(lines.linePos(issue.pos[0]).line, '请检查 YAML 语法，只能导入单个文档且不支持自定义标签')
  const positions = new WeakMap<object, number>()
  let nodes = 0

  /** 无原型对象隔离外部字段，按键查重避免宽映射逐项比较。 */
  function read(node: unknown, depth: number): unknown {
    if (!isNode(node)) return null
    const line = lines.linePos(node.range?.[0] ?? 0).line
    if (++nodes > 16384 || depth > 16) throw new SyntaxIssue(line, 'YAML 节点过多或嵌套超过 16 层')
    if (isAlias(node) || node.anchor || node.tag) throw new SyntaxIssue(line, '不支持 YAML 的锚点、别名和标签')
    if (isScalar(node)) return node.value
    if (isSeq(node)) return node.items.map(item => read(item, depth + 1))
    if (!isMap(node)) throw new SyntaxIssue(line, '无法读取 YAML 对象')
    const object: Fields = Object.create(null)
    positions.set(object, line)
    for (const pair of node.items) {
      const key = read(pair.key, depth + 1)
      if (typeof key !== 'string' || ['<<', '__proto__', 'constructor', 'prototype'].includes(key)) {
        throw new SyntaxIssue(line, '不支持该 YAML 字段名或合并键')
      }
      if (Object.hasOwn(object, key)) {
        const offset = isNode(pair.key) ? pair.key.range?.[0] : undefined
        throw new SyntaxIssue(offset == null ? line : lines.linePos(offset).line, 'YAML 字段重复')
      }
      object[key] = read(pair.value, depth + 1)
    }
    return object
  }
  const root = read(document.contents, 0)
  if (!fields(root)) throw new SyntaxIssue(1, 'Pingora YAML 顶层需要配置对象')
  return { root, positions }
}
