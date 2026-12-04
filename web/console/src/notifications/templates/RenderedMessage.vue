<script setup lang="ts">
import { computed } from 'vue'
import MarkdownIt from 'markdown-it'
import type { ChannelKind } from '../api'
import type { TemplateContent, TemplateFormat, TemplatePhase } from './api'

const props = defineProps<{
  content: TemplateContent
  format: TemplateFormat
  channelKind?: ChannelKind
  phase?: TemplatePhase
  severity?: string
}>()

// 预览仅呈现排版，外部图片和可点击跳转由实际消息客户端处理。
const markdown = new MarkdownIt({ html: false, linkify: false }).disable(['image', 'link', 'autolink'])
const markdownBody = computed(() => props.format === 'markdown' ? markdown.render(props.content.body) : '')
const showMarkdownTitle = computed(() => props.channelKind !== 'dingtalk' || !/^#{1,6}\s/.test(props.content.body))
const tone = computed(() => {
  if (props.phase === 'recovery') return 'recovery'
  if (props.phase === 'test' || props.severity === 'info') return 'test'
  return props.severity === 'critical' ? 'critical' : 'fault'
})
const jsonBody = computed(() => {
  try { return JSON.stringify(JSON.parse(props.content.body), null, 2) }
  catch { return props.content.body }
})
const emailDocument = computed(() => {
  if (props.format !== 'html') return ''
  const csp = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">`
  const body = props.content.body
  return body.startsWith('<!doctype html>') && body.includes('<head>')
    ? body.replace('<head>', `<head>${csp}`)
    : `<!doctype html><html lang="zh-CN"><head>${csp}<meta charset="utf-8"></head><body>${body}</body></html>`
})
</script>

<template>
  <div class="message-preview" :data-format="format">
    <template v-if="format === 'html'">
      <p class="message-subject"><span>邮件主题</span>{{ content.title }}</p>
      <iframe class="message-email" :srcdoc="emailDocument" title="邮件正文预览" sandbox="" />
    </template>
    <template v-else-if="format === 'json'">
      <p class="message-subject"><span>请求正文</span>application/json</p>
      <pre class="message-json"><code>{{ jsonBody }}</code></pre>
    </template>
    <article v-else class="message-robot" :data-kind="channelKind" :data-tone="tone" :aria-label="content.title">
      <h3 v-if="showMarkdownTitle" class="message-robot-title">{{ content.title }}</h3>
      <div class="message-markdown" v-html="markdownBody" />
    </article>
  </div>
</template>

<style scoped>
.message-preview {
  overflow: hidden;
  border: 1px solid var(--console-border);
  border-radius: 12px;
  background: var(--console-surface-muted);
}
.message-subject {
  display: grid;
  gap: 4px;
  margin: 0;
  padding: 12px 16px;
  font-weight: 650;
  color: var(--console-text);
  border-bottom: 1px solid var(--console-border);
  overflow-wrap: anywhere;
}
.message-subject span { font-size: 12px; font-weight: 400; color: var(--console-muted); }
.message-email { display: block; border: 0; inline-size: 100%; block-size: clamp(350px, 58vh, 520px); }
.message-json { margin: 0; padding: 16px; white-space: pre-wrap; overflow-wrap: anywhere; }
.message-robot { background: var(--console-surface); overflow-wrap: anywhere; }
.message-robot-title { margin: 0; padding: 14px 18px 0; font-size: 17px; font-weight: 650; }
.message-robot[data-kind='feishu'] .message-robot-title {
  border-bottom: 1px solid color-mix(in srgb, var(--message-tone) 22%, var(--console-border));
  background: color-mix(in srgb, var(--message-tone) 12%, var(--console-surface));
  padding-block-end: 14px;
}
.message-robot[data-tone='fault'] { --message-tone: #c88735; }
.message-robot[data-tone='recovery'] { --message-tone: #43a67e; }
.message-robot[data-tone='test'] { --message-tone: #5889d3; }
.message-robot[data-tone='critical'] { --message-tone: #df687c; }
.message-markdown { padding: 16px 18px; line-height: 1.6; }
.message-markdown :deep(h2) { margin: 0 0 10px; font-size: 18px; }
.message-markdown :deep(p), .message-markdown :deep(ul), .message-markdown :deep(ol) { margin: 0 0 10px; }
.message-markdown :deep(ul), .message-markdown :deep(ol) { padding-inline-start: 20px; }
.message-markdown :deep(blockquote) {
  margin: 10px 0;
  padding: 8px 12px;
  border-inline-start: 3px solid var(--message-tone);
  background: var(--console-surface-muted);
}
.message-markdown :deep(:last-child) { margin-block-end: 0; }
.message-markdown :deep(pre) { white-space: pre-wrap; overflow-wrap: anywhere; }
.message-markdown :deep(table) { width: 100%; }
</style>
