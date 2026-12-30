<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { message } from 'ant-design-vue'
import DomainCertificateDialog from '../domains/DomainCertificateDialog.vue'
import { getPublicDomains, type PublicDomain } from '../public-api'

const props = defineProps<{ canManage: boolean }>()
const emit = defineEmits<{ refresh: [] }>()
const picking = ref(false)
const loading = ref(false)
const domains = ref<PublicDomain[]>([])
const host = ref<string>()
const active = ref<string>()
const current = computed(() => domains.value.find(row => row.host === active.value))
const options = computed(() => domains.value.map(row => ({ label: row.host + ' · ' + row.owner, value: row.host })))
const otherHosts = computed(() => domains.value.filter(row => !row.certificate_id
  && row.owner === current.value?.owner && row.host !== active.value).map(row => row.host))
let reading: AbortController | undefined

function close() {
  reading?.abort()
  loading.value = picking.value = false
  active.value = host.value = undefined
  domains.value = []
}
watch(() => props.canManage, close)
onBeforeUnmount(close)

async function load() {
  reading?.abort()
  const request = new AbortController()
  reading = request
  loading.value = true
  try {
    const rows = await getPublicDomains(request.signal)
    if (request.signal.aborted) return
    const previous = current.value
    domains.value = rows
    if (previous && (!current.value || previous.owner !== current.value.owner
      || previous.certificate_id !== current.value.certificate_id)) {
      close()
      message.warning('域名或关联证书已变更，请重新选择。')
    }
  } catch (reason) {
    if (!request.signal.aborted) message.error(reason instanceof Error ? reason.message : '加载域名失败')
  } finally {
    if (!request.signal.aborted) loading.value = false
  }
}
function open() {
  picking.value = true
  void load()
}
function view() {
  if (!host.value || loading.value) return
  active.value = host.value
  picking.value = false
}
</script>

<template>
  <a-button @click="open">域名续签与历史</a-button>
  <a-modal :open="picking" title="域名续签与历史" centered ok-text="查看" cancel-text="取消"
    :ok-button-props="{ disabled: !host || loading }" @cancel="close" @ok="view">
    <p>选择域名查看原有续签任务、签发日志及历史证书。</p>
    <a-select v-model:value="host" aria-label="选择域名" show-search option-filter-prop="label"
      :options="options" :loading="loading" placeholder="搜索域名或账号" style="width: 100%" />
  </a-modal>
  <DomainCertificateDialog v-if="current" :key="current.host" :domain="current" :other-hosts="otherHosts"
    :can-manage="canManage" @close="close" @renewed="load(); emit('refresh')" @changed="close(); emit('refresh')" />
</template>
