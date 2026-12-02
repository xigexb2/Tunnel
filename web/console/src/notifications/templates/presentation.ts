import { eventLabels, type EventKind } from '../api'
import type { ChannelTemplate } from './api'

export const templateEventLabel = (event: string) => eventLabels[event as EventKind | 'channel_test'] ?? event
export const templateStateLabel = (row: ChannelTemplate) => row.customized ? '自定义' : row.built_in ? '渠道预置' : '空模板'
