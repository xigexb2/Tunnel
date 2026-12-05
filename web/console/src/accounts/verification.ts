/**
 * 校验认证输入格式并生成与管理 API 一致的确认请求字段。
 *
 * 创建时间：2026-12-05T15:51:00+08:00
 * 版本：0.0.1
 * 作者：xigexb
 */

/** 敏感操作只接受当前认证方式对应的字段。 */
export type Verification = { password: string; code?: never } | { code: string; password?: never }

/** 判断输入是否为六位数字，允许前导零。 */
export function validVerificationCode(value: string) {
  return /^\d{6}$/.test(value)
}

/** 将恢复码中用于排版的 ASCII 空格和连字符去掉，再统一为大写。 */
export function recoveryCodeValue(value: string) {
  return value.replace(/[ -]/g, '').toUpperCase()
}

/** 核对恢复码经规范化后是否为 26 位 Base32 字符。 */
export function validRecoveryCode(value: string) {
  return /^[A-Z2-7]{26}$/.test(recoveryCodeValue(value))
}

/** 根据服务端声明的认证方式生成确认字段，输入不完整时返回空值。 */
export function verificationInput(value: string, useCode: boolean): Verification | undefined {
  if (useCode) return validVerificationCode(value) ? { code: value } : undefined
  if (value) return { password: value }
}
