/** 单文件输入限制，实际业务配置在解析后另行检查。 */
export const MAX_FILE_BYTES = 256 * 1024

/** 仅传递可直接展示的固定提示，错误消息不携带源配置。 */
export class SyntaxIssue extends Error {
  constructor(readonly line: number, message: string) { super(message) }
}
