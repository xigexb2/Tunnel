/**
 * 客户端名称的输入校验，供创建和编辑共用。
 *
 * 创建时间：2026-12-05T21:23:37+08:00
 * 版本：0.0.1
 * 作者：xigexb
 */

/** 校验去掉首尾空白后的名称，长度与管理 API 一样按 UTF-8 字节计算。 */
export function clientLabelError(label: string) {
  if (!label) return '请输入客户端名称'
  if (new TextEncoder().encode(label).length > 120) return '客户端名称不能超过 120 字节，请缩短后重试'
  if (/\p{Cc}/u.test(label)) return '客户端名称不能包含控制字符'
  return ''
}

/** 与服务端保持一致，避免在提交后才发现多字节备注超长。 */
export function clientNoteError(note: string) {
  if (new TextEncoder().encode(note).length > 360) return '客户端备注不能超过 360 字节，请缩短后重试'
  if (/\p{Cc}/u.test(note)) return '客户端备注不能包含换行、制表符等控制字符'
  return ''
}
