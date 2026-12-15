/**
 * 集中检查 Nginx 和 Pingora 互转时不应复制的 HTTP 凭据和私钥。
 * 创建时间：2026-12-15T16:57:24+08:00
 * 版本：0.0.3
 * 作者：xigexb
 */
import type { HttpHeaderRule } from '../../generated/openapi'

/** 覆盖常用认证头、会话标识与应用自定义的密钥头。 */
const credential = /authorization|cookie|token|api[-_]?key|secret|passw(?:or)?d|credential|(?:^|[-_])(?:auth|session|signature|key)(?:[-_]|$)/i

/** 识别 PEM、认证方案、URL 用户信息与常见凭据参数，诊断不得回显原文。 */
export function sensitiveText(value: string): boolean {
  return /-----BEGIN [^-]*PRIVATE KEY-----|(?:^|\s)(?:basic|bearer|digest)\s+\S|\/\/[^/?#\s]*@/i.test(value)
    || /(?:[?&#;]|\b)(?:[a-z0-9_-]{0,64}(?:token|password|passwd|secret|api[-_]?key|signature)|key|auth|sig|session|jwt)\s*[:=]/i.test(value)
}

/** 同时检查头名称、固定值及动态引用来源，防止改名后带出认证信息。 */
export function sensitiveHeader(rule: HttpHeaderRule): boolean {
  return credential.test(rule.name) || (rule.source === 'request_header' && credential.test(rule.value ?? ''))
    || sensitiveText(rule.value ?? '')
}
