import { api } from '../../api'
import type { ChannelKind } from '../api'

export type TemplatePhase = 'fault' | 'recovery' | 'test'
export type TemplateFormat = 'markdown' | 'html' | 'json'

export type TemplateContent = {
  title: string
  body: string
}

export type ChannelTemplate = TemplateContent & {
  event_type: string
  event_name?: string
  phase: TemplatePhase
  customized: boolean
  built_in: boolean
  default_content?: TemplateContent | null
  revision: string | null
}

export type TemplateVariable = { name: string; label: string }
export type TemplateLimits = { title_bytes: number; body_bytes: number }
export type ChannelTemplateCatalog = {
  kind: ChannelKind
  format: TemplateFormat
  items: ChannelTemplate[]
  variables: TemplateVariable[]
  limits: TemplateLimits
}

export const templatePhaseLabels: Record<TemplatePhase, string> = {
  fault: '触发',
  recovery: '恢复',
  test: '渠道测试',
}
export const templatePhaseLabel = (phase: TemplatePhase) => Object.hasOwn(templatePhaseLabels, phase)
  ? templatePhaseLabels[phase] : '未识别的触发阶段'

const templatesPath = (channel: string) => '/notification-channels/' + encodeURIComponent(channel) + '/templates'
const templatePath = (channel: string, template: Pick<ChannelTemplate, 'event_type' | 'phase'>) =>
  templatesPath(channel) + '/' + encodeURIComponent(template.event_type) + '/' + encodeURIComponent(template.phase)

export const channelTemplates = (channel: string, signal: AbortSignal) =>
  api<ChannelTemplateCatalog>(templatesPath(channel), 'GET', undefined, signal)

export type TemplateKind = { kind: ChannelKind; name: string; format: TemplateFormat }
export type MessagePreview = TemplateContent & { format: TemplateFormat }
const builtIns = '/notification-templates'
export const templateKinds = (signal: AbortSignal) => api<{ kinds: TemplateKind[] }>(builtIns, 'GET', undefined, signal)
export const defaultTemplates = (kind: ChannelKind, signal: AbortSignal) =>
  api<ChannelTemplateCatalog>(builtIns + '/' + kind, 'GET', undefined, signal)

export function previewDefault(kind: ChannelKind, row: ChannelTemplate, signal: AbortSignal) {
  const url = [builtIns, kind, encodeURIComponent(row.event_type), row.phase, 'preview'].join('/')
  return api<MessagePreview>(url, 'POST', { title: row.title, body: row.body }, signal)
}

export const saveTemplate = (channel: string, template: ChannelTemplate, content: TemplateContent, signal: AbortSignal) =>
  api<ChannelTemplate>(templatePath(channel, template), 'PUT', { ...content, revision: template.revision }, signal)

export const resetTemplate = (channel: string, template: ChannelTemplate, signal: AbortSignal) =>
  api<ChannelTemplate>(templatePath(channel, template) + '?' + new URLSearchParams({ revision: template.revision ?? '' }), 'DELETE', undefined, signal)

export const previewTemplate = (channel: string, template: ChannelTemplate, content: TemplateContent, signal: AbortSignal) =>
  api<MessagePreview>(templatePath(channel, template) + '/preview', 'POST', content, signal)
