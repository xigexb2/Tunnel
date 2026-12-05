<script setup lang="ts">
import { onBeforeUnmount, reactive, ref } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError } from '../../api'
import BandwidthRateField from '../BandwidthRateField.vue'
import { bandwidthFields, describeRate, rateDraft, readRate } from '../bandwidth-fields'
import { closeActiveLink, limitActiveLink, type ActiveLink } from './api'

const props = defineProps<{ link: ActiveLink; mode: 'limit' | 'close'; name: string }>()
const emit = defineEmits<{ close: []; updated: [link?: ActiveLink] }>()
const lifetime = new AbortController()
const busy = ref(false)
const error = ref('')
const draft = reactive({
  ingress: rateDraft(props.link.bandwidth?.ingress),
  egress: rateDraft(props.link.bandwidth?.egress),
})

onBeforeUnmount(() => lifetime.abort())

function reset() {
  draft.ingress = rateDraft()
  draft.egress = rateDraft()
}

/** 将本次操作限定到弹窗所示连接的固定标识。 */
async function save() {
  if (busy.value || lifetime.signal.aborted) return
  busy.value = true
  error.value = ''
  const { signal } = lifetime
  try {
    if (props.mode === 'limit') {
      const link = await limitActiveLink(props.link.id, {
        ingress: readRate(draft.ingress, '入向'),
        egress: readRate(draft.egress, '出向'),
      }, signal)
      if (signal.aborted) return
      message.success('链路限速已更新')
      emit('updated', link)
    } else {
      await closeActiveLink(props.link.id, signal)
      if (signal.aborted) return
      message.success('已向链路发出断开请求')
      emit('updated')
    }
    emit('close')
  } catch (reason) {
    if (signal.aborted) return
    if (reason instanceof ApiError && reason.status === 404) {
      message.info('该链路已结束')
      emit('updated')
      emit('close')
      return
    }
    error.value = reason instanceof Error ? reason.message : '链路操作失败，请重试'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <a-modal :open="true" centered :title="mode === 'limit' ? '设置链路限速' : '断开链路'"
    :mask-closable="false" :closable="!busy" :keyboard="!busy" :confirm-loading="busy"
    :ok-text="mode === 'limit' ? '保存限速' : '确认断开'" :ok-button-props="{ danger: mode === 'close' }"
    :cancel-button-props="{ disabled: busy }" cancel-text="取消" @ok="save" @cancel="emit('close')">
    <a-alert v-if="error" :message="error" type="error" show-icon class="link-action-error" />
    <p class="link-action-subject"><strong>{{ name }}</strong><span v-if="link.peer"> · {{ link.peer }}</span></p>
    <template v-if="mode === 'limit'">
      <p>入向是访问方到内网目标，出向方向相反。链路限速与已有的映射和客户端限速同时生效。</p>
      <a-form :model="draft" class="link-rate-form" layout="vertical" @finish="save">
        <BandwidthRateField v-for="(label, key) in bandwidthFields" :key="key" v-model="draft[key]"
          :label="label" :choice="'为' + label + '添加链路限速'" :disabled="busy" />
        <a-button html-type="button" :disabled="busy || (!draft.ingress.enabled && !draft.egress.enabled)"
          @click="reset">两向恢复默认</a-button>
        <button type="submit" hidden />
      </a-form>
      <div class="link-saved-rates">
        当前设置　入向 {{ describeRate(link.bandwidth?.ingress, '继承默认') }}
        ／ 出向 {{ describeRate(link.bandwidth?.egress, '继承默认') }}
      </div>
    </template>
    <p v-else>此操作将立即结束选中的连接或会话。</p>
  </a-modal>
</template>

<style scoped>
.link-action-error { margin-block-end: 12px; }
.link-action-subject { overflow-wrap: anywhere; }
.link-rate-form { display: grid; gap: 12px; }
.link-rate-form > :deep(.ant-btn) { justify-self: start; }
.link-saved-rates { margin-block-start: 14px; color: var(--console-muted); overflow-wrap: anywhere; }
</style>
