<script setup lang="ts">
import { defineAsyncComponent } from 'vue'
import ConsoleIcon from '../layout/ConsoleIcon.vue'
import { channelLabels } from './api'
import { templatePhaseLabel } from './templates/api'
import { templateFormatLabels, templateStateLabel } from './templates/presentation'
import { useTemplateGallery } from './templates/useTemplateGallery'
import RenderedMessage from './templates/RenderedMessage.vue'

const TemplateEditor = defineAsyncComponent(() => import('./templates/TemplateEditor.vue'))
const {
  allowed, canManage, kinds, kind, selectKind, channelOptions, channelId, channel, sourceError, catalog, loading, error,
  revision, groups, allEvents, keyword, event, phase, active, template, preview, rendering, previewError, attempt, editing, updateTemplate,
} = useTemplateGallery()
const symbols = {
  dingtalk: 'M3 4l17 5-9 2 5 2-7 7 2-6-4-1 3-2-5-3z',
  wecom: 'M8 16l-4 2 1-4a7 7 0 1 1 12-5 M21 14a5 5 0 1 0-4 5l3 1-1-3q2-1 2-3M6 8h.01M10 8h.01M14 14h.01M17 14h.01',
  feishu: 'M3 10l18-7-7 18-4-8z M10 13L21 3',
  webhook: 'M7 6l-5 6 5 6M17 6l5 6-5 6M14 4l-4 16',
  email: 'M2 5h20v14H2z M2 6l10 7 10-7',
}
</script>

<template>
  <a-alert v-if="!allowed" type="info" message="当前账号无通知模板查看权限" show-icon />
  <section v-else class="table-panel gallery" aria-label="通知模板">
    <div class="channel-types" role="group" aria-label="渠道类型">
      <button v-for="item in kinds" :key="item.kind" type="button" class="channel-type"
        :data-kind="item.kind" :aria-pressed="kind === item.kind" @click="selectKind(item.kind)">
        <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"
          stroke-linejoin="round" stroke-linecap="round"><path :d="symbols[item.kind]" /></svg>
        <span>{{ item.name || channelLabels[item.kind] }}</span>
      </button>
    </div>
    <div class="source">
      <template v-if="channelOptions.length > 1">
        <label for="template-source">模板来源</label>
        <a-select id="template-source" v-model:value="channelId" :options="channelOptions"
          show-search option-filter-prop="label" />
      </template>
      <span v-else>{{ canManage ? '系统默认模板 · 添加渠道后可自定义' : '系统默认模板' }}</span>
      <a-button class="refresh" :loading="loading" @click="revision++">
        <template #icon><ConsoleIcon name="sync" /></template>刷新
      </a-button>
    </div>
    <a-alert v-if="sourceError" type="warning" :message="sourceError" show-icon />
    <a-alert v-if="error" type="error" :message="error" show-icon />
    <div v-else class="template-body" :aria-busy="loading">
      <aside class="event-list" aria-label="通知场景">
        <a-input-search v-model:value="keyword" aria-label="搜索场景、标题或正文" placeholder="搜索场景、标题或正文" allow-clear />
        <ul>
          <li v-for="group in groups" :key="group.value">
            <button type="button" :aria-pressed="group.value === active?.value" @click="event = group.value">
              <span>{{ group.label }}</span>
              <span v-if="group.items.some(item => item.customized)" class="custom">自定义</span>
              <ConsoleIcon name="chevron" />
            </button>
          </li>
        </ul>
      </aside>
      <a-select class="mobile-events" aria-label="通知场景" :value="active?.value" :options="allEvents" :loading="loading"
        show-search option-filter-prop="label" @update:value="keyword = ''; event = $event" />
      <section v-if="active && template && catalog" class="detail">
        <header>
          <div>
            <h2>{{ active.label }}</h2>
            <span>{{ channelLabels[kind] }} · {{ templateFormatLabels[catalog.format] }}<template v-if="channel"> · {{ templateStateLabel(template) }}</template></span>
          </div>
          <div class="phases" role="group" aria-label="通知阶段">
            <button v-for="item in active.items" :key="item.phase" type="button" :data-phase="item.phase"
              :aria-pressed="item.phase === template.phase" @click="phase = item.phase">{{ templatePhaseLabel(item.phase) }}</button>
          </div>
        </header>
        <div class="preview-stage" :aria-busy="rendering">
          <a-alert v-if="previewError" type="error" show-icon :message="previewError">
            <template #action><a-button size="small" @click="attempt++">重试</a-button></template>
          </a-alert>
          <RenderedMessage v-else-if="preview" :content="preview" :format="preview.format" :channel-kind="kind" :phase="template.phase" />
          <a-spin v-else-if="rendering" />
          <a-empty v-else description="此场景暂无模板内容" />
        </div>
        <footer>
          <span>示例数据预览，不会发送通知</span>
          <a-button v-if="channel" type="primary" @click="editing = template">编辑模板</a-button>
        </footer>
        <details v-if="!channel" class="source-code">
          <summary>查看模板内容</summary>
          <p>{{ template.title }}</p>
          <pre>{{ template.body }}</pre>
        </details>
      </section>
      <a-spin v-else-if="loading" class="placeholder" />
      <a-empty v-else class="placeholder" description="没有符合条件的模板" />
    </div>
    <TemplateEditor v-if="editing && channel && catalog" :key="channel.id" :channel="channel" :template="editing"
      :catalog="catalog" @close="editing = undefined" @updated="updateTemplate" />
  </section>
</template>

<style scoped>
.gallery { container-type: inline-size; display: grid; gap: 16px; color: var(--console-text); }
.gallery > *, .template-body > * { min-inline-size: 0; }
.channel-types { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 10px; }
button[aria-pressed] { border: 0; color: inherit; background: none; cursor: pointer; }
button:focus-visible { outline: 2px solid var(--console-focus); outline-offset: -2px; }
button.channel-type {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 10px;
  flex-wrap: wrap;
  border: 1px solid var(--console-border);
  border-radius: 9px;
  min-block-size: 56px;
  padding: 10px 4px;
  font-weight: 600;
}
.channel-type[data-kind="dingtalk"] { --kind: #1677e7; }
.channel-type[data-kind="wecom"] { --kind: #0a9a6f; }
.channel-type[data-kind="feishu"] { --kind: #5668e8; }
.channel-type[data-kind="webhook"] { --kind: #8b54bd; }
.channel-type[data-kind="email"] { --kind: #c2681e; }
.channel-type[aria-pressed="true"], .channel-type:hover {
  border-color: var(--kind);
  background: color-mix(in srgb, var(--kind) 9%, var(--console-surface));
}
.channel-type svg { width: 29px; height: 29px; padding: 5px; color: white; background: var(--kind); border-radius: 8px; }
.source, .detail header, .detail footer { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.source > span, .detail header span, .detail footer { font-size: 13px; color: var(--console-muted); }
.source > span { flex: 1; }
.source .ant-select { flex: 1; min-width: 110px; max-width: 320px; }
.refresh { margin-inline-start: auto; }
.template-body { display: grid; grid-template-columns: clamp(228px, 27%, 320px) minmax(0, 1fr); border-block-start: 1px solid var(--console-border); }
.event-list { padding: 18px 18px 0 0; border-inline-end: 1px solid var(--console-border); }
.event-list ul { margin: 12px 0 0; padding: 0; list-style: none; max-block-size: clamp(350px, 55vh, 620px); overflow: auto; }
.event-list button {
  display: flex;
  align-items: center;
  gap: 8px;
  inline-size: 100%;
  text-align: start;
  padding: 10px 12px;
  margin-block-end: 2px;
  border-radius: 7px;
}
.event-list button:hover { background: var(--console-hover); }
.event-list button[aria-pressed="true"] { background: var(--console-selected); color: var(--console-link); font-weight: 600; }
.event-list svg { margin-inline-start: auto; flex: none; }
.event-list .custom { color: var(--console-muted); font-size: 12px; white-space: nowrap; }
.mobile-events { display: none; }
.detail { display: flex; flex-direction: column; gap: 18px; padding: 18px 0 0 24px; }
.detail header, .detail footer { justify-content: space-between; }
.detail h2 { font-size: 18px; font-weight: 650; margin: 0 0 3px; }
.phases { display: flex; gap: 3px; padding: 3px; background: var(--console-surface-muted); border-radius: 8px; }
.phases button { font-weight: 500; padding: 6px 16px; border-radius: 6px; }
.phases button[aria-pressed="true"] { background: var(--console-surface); box-shadow: var(--console-shadow); font-weight: 650; }
.phases [aria-pressed="true"][data-phase='fault'] { color: var(--console-danger); }
.phases [aria-pressed="true"][data-phase='recovery'] { color: var(--console-success); }
.preview-stage {
  display: grid;
  justify-items: center;
  align-items: center;
  flex: 1;
  min-block-size: 200px;
  padding: clamp(12px, 3cqi, 36px);
  border-radius: 10px;
  background: var(--console-surface-muted);
}
.preview-stage > * { min-inline-size: 0; inline-size: min(100%, 584px); }
.preview-stage > [data-format=html] { inline-size: min(100%, 740px); }
.placeholder { align-self: center; padding: 36px; }
.source-code { color: var(--console-muted); font-size: 13px; overflow-wrap: anywhere; }
.source-code summary { cursor: pointer; color: var(--console-link); }
.source-code p { margin: 12px 0 6px; }
.source-code pre { white-space: pre-wrap; font-size: inherit; }
@container (max-width: 735px) {
  .channel-types { gap: 6px; }
  button.channel-type { flex-direction: column; gap: 4px; font-size: 12px; }
  .template-body { grid-template-columns: minmax(0, 1fr); gap: 14px; padding-top: 14px; }
  .event-list { display: none; }
  .mobile-events { display: block; }
  .detail { padding: 0; gap: 14px; }
  .phases button { padding: 6px 12px; }
  .preview-stage { padding: 10px; }
}
@container (max-width: 350px) {
  button.channel-type { font-size: 11px; padding-inline: 0; }
}
@container (max-width: 310px) {
  .channel-types { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}
</style>
