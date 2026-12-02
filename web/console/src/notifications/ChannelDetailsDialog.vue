<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { api, ApiError } from '../api'
import { channelDetails, channelLabels, deliveryEventLabel, phaseLabels, when, type Channel, type ChannelDetails } from './api'

const props = defineProps<{ channel: Channel; canConfigure: boolean }>()
const emit = defineEmits<{ close: []; deleted: [] }>()
const details = ref<ChannelDetails>()
const loading = ref(false)
const deleting = ref(false)
const confirming = ref(false)
const error = ref('')
const controller = new AbortController()
const canDelete = computed(() => details.value && !details.value.references.length && !loading.value && !deleting.value)

async function load() {
  loading.value = true
  try {
    details.value = await channelDetails(props.channel.id, controller.signal)
  } catch (reason) {
    if (!controller.signal.aborted) error.value = reason instanceof Error ? reason.message : '无法查询渠道详情'
  } finally {
    loading.value = false
  }
}

async function remove() {
  if (!props.canConfigure || !details.value || !canDelete.value || !confirming.value) return
  deleting.value = true
  error.value = ''
  try {
    const path = '/notification-channels/' + encodeURIComponent(details.value.id)
    await api(path + '?revision=' + details.value.revision, 'DELETE', undefined, controller.signal)
    emit('deleted')
  } catch (reason) {
    if (controller.signal.aborted) return
    confirming.value = false
    if (reason instanceof ApiError && reason.status === 409) {
      details.value = undefined
      await load()
    }
    error.value = reason instanceof Error ? reason.message : '无法删除渠道'
  } finally {
    deleting.value = false
  }
}

onMounted(load)
onUnmounted(() => controller.abort())
watch(() => props.canConfigure, allowed => { if (!allowed) confirming.value = false })
</script>

<template>
  <a-modal :open="true" :title="'渠道详情 · ' + channel.name" :closable="!deleting"
    :mask-closable="!deleting" :keyboard="!deleting" @cancel="emit('close')">
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <a-spin :spinning="loading">
      <template v-if="details">
        <p class="metadata">{{ channelLabels[details.kind] }} · {{ details.enabled ? '已启用' : '已停用' }}</p>
        <h4>引用规则（{{ details.references.length }}）</h4>
        <ul v-if="details.references.length" class="list">
          <li v-for="rule in details.references" :key="rule.id">
            {{ rule.name }}<span v-if="!rule.enabled">（已停用）</span>
          </li>
        </ul>
        <p v-else class="metadata">暂无规则引用。</p>
        <h4>最近投递</h4>
        <ul v-if="details.recent_deliveries.length" class="list">
          <li v-for="delivery in details.recent_deliveries" :key="delivery.id">
            <span>{{ deliveryEventLabel(delivery) }} · {{ phaseLabels[delivery.status] ?? delivery.status }}</span>
            <time class="metadata">{{ when(delivery.finished_at ?? delivery.created_at) }}</time>
          </li>
        </ul>
        <p v-else class="metadata">暂无投递记录。</p>
        <a-alert v-if="canConfigure && details.references.length"
          message="请先从所列规则移除此渠道，再执行删除。" type="info" show-icon />
        <a-alert v-if="confirming" type="warning" show-icon message="确认删除该渠道？"
          description="渠道删除后停止后续发送，进行中的发送请求可能完成。现有投递记录按原保留策略清理。" />
      </template>
    </a-spin>
    <template #footer>
      <a-button :disabled="deleting" @click="confirming ? confirming = false : emit('close')">
        {{ confirming ? '返回' : '关闭' }}
      </a-button>
      <a-button v-if="canConfigure && details" danger :type="confirming ? 'primary' : 'default'"
        :disabled="!canDelete && !deleting" :loading="deleting" @click="confirming ? remove() : confirming = true">
        {{ confirming ? '确认删除' : '删除渠道' }}
      </a-button>
    </template>
  </a-modal>
</template>

<style scoped>
.metadata { color: var(--console-muted); }
.list { padding-inline-start: 20px; }
.list li { padding-block: 3px; overflow-wrap: anywhere; }
.list time { display: block; }
</style>
