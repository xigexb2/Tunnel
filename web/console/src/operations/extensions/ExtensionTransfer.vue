<!--
  导入预览和导出共用同一份只读配置，确认导入只会修改本地草稿。
  创建时间：2026-12-15T22:44:00+08:00
  版本：0.0.3
  作者：xigexb
-->
<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { RadioGroup as ARadioGroup } from 'ant-design-vue'
import { appendProfile, formatOptions, serialize, summary, type Format, type ImportFile } from './codec'
import type { ExtensionProfile } from './model'

const props = defineProps<{
  base: ExtensionProfile
  incoming?: ImportFile
  format: Format
  canApply: boolean
}>()
const emit = defineEmits<{ close: []; apply: [profile: ExtensionProfile, format: Format] }>()
const output = ref<Format>(props.incoming?.format ?? props.format)
const hasItems = Boolean(props.base.plugins.length || props.base.virtual_networks.length)
const action = ref(hasItems ? 'append' : 'replace')
const preview = ref<HTMLTextAreaElement>()
const status = ref('')
const copying = ref(false)
const result = computed(() => {
  if (!props.incoming) return { value: props.base }
  if (action.value === 'replace') return { value: props.incoming.profile }
  try {
    return { value: appendProfile(props.base, props.incoming.profile) }
  } catch (error) {
    return { error: error instanceof Error ? error.message : '追加失败，请检查导入内容。' }
  }
})
const content = computed(() => serialize(result.value.value ?? props.incoming!.profile, output.value))
const filename = computed(() => 'tunnel-extensions.' + (output.value === 'json' ? 'json' : 'yml'))
watch([action, output], () => { status.value = '' })

/** 复制失败时保留可选择的文本，支持未启用剪贴板接口的本地管理台。 */
async function copy() {
  if (copying.value) return
  const text = content.value
  copying.value = true
  try {
    await navigator.clipboard.writeText(text)
    if (content.value === text) status.value = '已复制配置。'
  } catch {
    if (content.value === text) {
      preview.value?.focus()
      preview.value?.select()
      status.value = '浏览器无法自动复制，已选中文本，请手动复制。'
    }
  } finally { copying.value = false }
}

/** 下载的字节与当前预览一致，不包含设备本机的文件内容。 */
function download() {
  const type = output.value === 'json' ? 'application/json' : 'application/yaml'
  const url = URL.createObjectURL(new Blob([content.value], { type: type + ';charset=utf-8' }))
  try {
    const link = document.createElement('a')
    link.href = url
    link.download = filename.value
    link.click()
    status.value = '已请求下载 ' + filename.value
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
}
</script>

<template>
  <a-modal open :title="incoming ? '导入预览' : '预览与导出'" :width="700" centered @cancel="emit('close')">
    <div class="transfer">
      <template v-if="incoming">
        <p>{{ incoming.name }} · {{ summary(incoming.profile) }}</p>
        <a-radio-group v-if="hasItems" v-model:value="action" aria-label="导入方式"
          :options="[{ label: '追加到草稿', value: 'append' }, { label: '替换整个草稿', value: 'replace' }]" />
        <a-alert v-if="result.error" type="error" show-icon :message="'无法追加，以下仅显示导入文件。' + result.error" />
        <a-alert v-else-if="hasItems && action === 'replace'" type="warning" show-icon
          :message="'将替换草稿中已有的 ' + summary(base) + '。保存配置后才会下发。'" />
        <p v-else>确认后仅更新本地草稿，保存配置后才会下发。</p>
      </template>
      <p v-else>导出当前草稿中的配置和相对路径。口令、私钥和其他本机文件需单独准备。</p>
      <div class="row">
        <strong v-if="result.value">{{ incoming ? '导入后' : '当前草稿' }} · {{ summary(result.value) }}</strong>
        <a-radio-group v-model:value="output" aria-label="预览格式" option-type="button" size="small" :options="formatOptions" />
      </div>
      <textarea ref="preview" readonly spellcheck="false" rows="14" wrap="off" aria-label="配置预览" :value="content" />
      <p role="status">{{ status || filename }}</p>
    </div>
    <template #footer>
      <div class="actions">
        <a-button @click="emit('close')">{{ incoming ? '取消' : '关闭' }}</a-button>
        <a-button :loading="copying" @click="copy">复制配置</a-button>
        <a-button :type="incoming ? 'default' : 'primary'" @click="download">下载文件</a-button>
        <a-button v-if="incoming" type="primary" :disabled="!canApply || !result.value"
          @click="result.value && emit('apply', result.value, output)">确认导入</a-button>
      </div>
    </template>
  </a-modal>
</template>

<style scoped>
.transfer { display: grid; grid-template-columns: minmax(0, 1fr); gap: 12px; max-height: 62dvh; overflow: auto; }
.row, .actions { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; justify-content: space-between; }
.actions { justify-content: flex-end; }
.actions :deep(.ant-btn) { margin: 0; }
p { margin: 0; color: var(--console-muted); overflow-wrap: anywhere; }
textarea { width: 100%; padding: 12px; font: 13px/1.6 monospace; color: var(--console-text);
  background: var(--console-surface-muted); border: 1px solid var(--console-control-border); border-radius: 6px;
  max-height: 38dvh; min-height: 112px; resize: vertical; }
</style>
