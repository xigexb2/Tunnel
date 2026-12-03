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

export const saveTemplate = (channel: string, template: ChannelTemplate, content: TemplateContent, signal: AbortSignal) =>
  api<ChannelTemplate>(templatePath(channel, template), 'PUT', { ...content, revision: template.revision }, signal)

export const resetTemplate = (channel: string, template: ChannelTemplate, signal: AbortSignal) =>
  api<ChannelTemplate>(templatePath(channel, template) + '?' + new URLSearchParams({ revision: template.revision ?? '' }), 'DELETE', undefined, signal)

export const previewTemplate = (channel: string, template: ChannelTemplate, content: TemplateContent, signal: AbortSignal) =>
  api<TemplateContent & { format: TemplateFormat }>(templatePath(channel, template) + '/preview', 'POST', content, signal)
