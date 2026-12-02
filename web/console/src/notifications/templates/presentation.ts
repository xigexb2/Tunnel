import { eventLabels, type ChannelKind, type EventKind } from '../api'
import type { ChannelTemplate, TemplateFormat } from './api'

export const templateFormats: Record<ChannelKind, TemplateFormat> = {
  dingtalk: 'markdown',
  wecom: 'markdown',
  feishu: 'markdown',
  email: 'html',
  webhook: 'json',
}

export const templateFormatLabels: Record<TemplateFormat, string> = {
  markdown: 'Markdown',
  html: 'HTML',
  json: 'JSON',
}

export const templateFormatHints: Record<TemplateFormat, string> = {
  markdown: '使用 Markdown 标题、列表和强调语法组织正文。',
  html: '使用 HTML 排版正文。将变量插入标签之间的文本中。',
  json: '填写 JSON 对象。将变量插入带双引号的字符串值中。',
}

export const templateEventLabel = (event: string) => eventLabels[event as EventKind | 'channel_test'] ?? event
export const templateStateLabel = (row: ChannelTemplate) => row.customized ? '自定义' : row.built_in ? '渠道预置' : '空模板'
