<script setup lang="ts">
import { onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { message } from 'ant-design-vue'
import { api, ApiError, type Mapping } from '../api'

type Direction = 'ingress' | 'egress'
type Quota = Record<Direction, string | null> & {
  ingress_reserved: string
  egress_reserved: string
  revision: string
  relay_after_ms: number
}

const props = defineProps<{ mapping: Mapping; canConfigure: boolean }>()
const directions = [
  { key: 'ingress', label: '入向' },
  { key: 'egress', label: '出向' },
] as const
const quota = ref<Quota>()
const draft = reactive<Record<Direction, string>>({ ingress: '', egress: '' })
const loading = ref(false)
const saving = ref(false)
const editing = ref(false)
const error = ref('')
const relayStart = ref('')
const controller = new AbortController()
const endpoint = '/mapping-quotas' + props.mapping.path.split('/').map(encodeURIComponent).join('/')

async function load() {
  if (loading.value || controller.signal.aborted) return
  loading.value = true
  error.value = ''
  try {
    quota.value = await api<Quota>(endpoint, 'GET', undefined, controller.signal)
  } catch (reason) {
    if (!controller.signal.aborted) error.value = reason instanceof Error ? reason.message : '无法读取流量配额。'
  } finally {
    loading.value = false
  }
}

function edit() {
  if (!quota.value || !props.canConfigure) return
  for (const { key } of directions) draft[key] = quota.value[key] ?? ''
  error.value = ''
  editing.value = true
}

function limit(value: string) {
  if (!value) return null
  if (!/^\d{1,19}$/.test(value) || BigInt(value) > 9223372036854775807n) {
    throw new Error('请输入 0 至 9,223,372,036,854,775,807 之间的整数字节数。')
  }
  return BigInt(value).toString()
}

async function save() {
  if (!quota.value || saving.value || !props.canConfigure) return
  error.value = ''
  saving.value = true
  try {
    quota.value = await api<Quota>(endpoint, 'PUT', {
      ingress: limit(draft.ingress.trim()),
      egress: limit(draft.egress.trim()),
      revision: quota.value.revision,
    }, controller.signal)
    editing.value = false
    message.success('流量配额已保存')
  } catch (reason) {
    if (controller.signal.aborted) return
    if (reason instanceof ApiError && reason.status === 409) {
      editing.value = false
      await load()
      if (!error.value) error.value = '配额已被修改，请查看当前值后重新配置。'
    } else {
      error.value = reason instanceof Error ? reason.message : '无法保存流量配额。'
    }
  } finally {
    saving.value = false
  }
}

onMounted(load)
onUnmounted(() => controller.abort())
watch(() => quota.value?.relay_after_ms, (deadline, _, cleanup) => {
  const remaining = (deadline ?? 0) - Date.now()
  relayStart.value = deadline && remaining > 0 ? new Date(deadline).toLocaleTimeString() : ''
  if (remaining > 0) {
    const timer = window.setTimeout(() => { relayStart.value = '' }, remaining)
    cleanup(() => window.clearTimeout(timer))
  }
})
</script>

<template>
  <span v-if="loading" role="status">正在读取流量配额</span>
  <a-space v-else direction="vertical" :size="4">
    <a-space v-if="error && !editing" wrap>
      <span role="alert">{{ error }}</span>
      <a-button type="link" size="small" @click="load">重新读取</a-button>
    </a-space>
    <template v-if="quota">
      <div v-for="{ key, label } in directions" :key="key">
        {{ label }} {{ quota[key] === null ? '不限额' : `${quota[key]} 字节` }}
        <template v-if="quota[key] !== null">，已预留 {{ quota[`${key}_reserved`] }} 字节</template>
      </div>
      <span v-if="relayStart" role="status">
        中继将在 {{ relayStart }} 起受理访问
      </span>
      <a-button v-if="canConfigure" type="link" size="small" @click="edit">配置流量配额</a-button>
    </template>
  </a-space>
  <a-modal :open="editing" :title="`${mapping.label} · 流量配额`" ok-text="保存"
    :confirm-loading="saving" :mask-closable="!saving" :closable="!saving" :keyboard="!saving"
    :cancel-button-props="{ disabled: saving }" @cancel="editing = false" @ok="save">
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <p>入向从访问方到内网目标，出向方向相反。预留额度跨重启保留。保存配额变更会关闭已有连接。</p>
    <p v-if="mapping.kind === 'xtcp'">启用配额后，访问统一经过中继。首次启用时先等待原直连授权到期。</p>
    <a-form layout="vertical" @finish="save">
      <a-form-item v-for="{ key, label } in directions" :key="key" :label="`${label}累计上限（字节）`">
        <a-input v-model:value="draft[key]" :aria-label="`${label}累计上限（字节）`"
          :disabled="saving" maxlength="19" inputmode="numeric" placeholder="留空表示不限额" />
      </a-form-item>
    </a-form>
  </a-modal>
</template>
