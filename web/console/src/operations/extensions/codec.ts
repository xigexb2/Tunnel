/**
 * 设备扩展使用同一份协议配置在表单、文件与管理接口之间转换。
 * 创建时间：2026-12-15T22:44:00+08:00
 * 版本：0.0.3
 * 作者：xigexb
 */
import { stringify } from 'yaml'
import { MAX_FILE_BYTES, SyntaxIssue } from '../../config-files/limits'
import { readYaml } from '../../config-files/yaml'
import type { ExtensionProfile } from './model'
import { validateProfile } from './validation'

export type Format = 'yaml' | 'json'
export type ImportFile = { name: string; format: Format; profile: ExtensionProfile }
export const formatOptions = [{ label: 'YAML', value: 'yaml' }, { label: 'JSON', value: 'json' }]

/** JSON 先执行严格语法检查，再用受限语法树捕获重复字段，避免静默覆盖已有配置。 */
export function parseProfile(raw: string, format: Format): ExtensionProfile {
  if (raw.length > MAX_FILE_BYTES) throw new Error('配置文件不能超过 256 KiB。')
  const text = raw.replace(/^\uFEFF/, '')
  if (!text.trim()) throw new Error('请填写扩展配置。需要清空所有扩展时请填入 {}。')
  if (format === 'json') {
    try { JSON.parse(text) } catch {
      throw new Error('JSON 语法错误，请检查双引号、逗号和括号。')
    }
  }
  let content: unknown
  try {
    content = readYaml(text).root
  } catch (reason) {
    if (reason instanceof SyntaxIssue) {
      const detail = format === 'json' ? reason.message.replaceAll('YAML', 'JSON') : reason.message
      throw new Error(`第 ${reason.line} 行：${detail}`)
    }
    throw new Error('配置解析失败，请检查文件格式与嵌套层级。')
  }
  return validateProfile(content)
}

/** 只序列化扩展字段，设备 ID、会话和保存版本均由管理台另行维护。 */
export function serialize(profile: ExtensionProfile, format: Format): string {
  return format === 'json' ? JSON.stringify(profile, null, 2) + '\n'
    : stringify(profile, { aliasDuplicateObjects: false, lineWidth: 0 })
}

/** 先限制文件大小，再严格解码 UTF-8，解析过程不改变当前草稿。 */
export async function readFile(file: File): Promise<ImportFile> {
  if (!/\.(?:json|ya?ml)$/i.test(file.name)) throw new Error('请选择 .yml、.yaml 或 .json 文件。')
  if (file.size > MAX_FILE_BYTES) throw new Error('配置文件不能超过 256 KiB。')
  const format = /\.json$/i.test(file.name) ? 'json' : 'yaml'
  let text: string
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer())
  } catch {
    throw new Error('读取文件失败，请选择 UTF-8 编码的文本文件。')
  }
  return { name: file.name, format, profile: parseProfile(text, format) }
}

/** 忽略对象的键顺序，保留列表顺序，避免仅因切换格式而产生新修订。 */
export function signature(profile: ExtensionProfile): string {
  return JSON.stringify(profile, (_, item) =>
    item && typeof item === 'object' && !Array.isArray(item)
      ? Object.fromEntries(Object.keys(item).sort().map(key => [key, item[key]]))
      : item)
}

/** 对导入后的完整结果再次校验，跨文件冲突必须在替换草稿前解决。 */
export function appendProfile(current: ExtensionProfile, incoming: ExtensionProfile) {
  return validateProfile({
    plugins: [...current.plugins, ...incoming.plugins],
    virtual_networks: [...current.virtual_networks, ...incoming.virtual_networks],
  })
}

export function summary(profile: ExtensionProfile) {
  return `${profile.plugins.length} 个插件 · ${profile.virtual_networks.length} 个虚拟网络`
}
