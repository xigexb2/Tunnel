<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { Modal, message } from 'ant-design-vue'
import { ApiError } from '../../api'
import DomainRenewalEditor from './DomainRenewalEditor.vue'
import { defaultMaxRetries } from './acme-options'
import { issuerInfo } from './acme-authority'
import {
  deleteRenewal, dnsProviders, readRenewal, runRenewal, saveRenewal,
  type RenewalPolicy, type RenewalWrite, type RenewalView,
} from './certificate-renewal-api'
import { formatDateTime } from '../../display/date-time'

const props = defineProps<{ host: string; otherHosts: string[]; active: boolean; canManage: boolean; certificateUploadedAt?: number }>()
const emit = defineEmits<{ busy: [busy: boolean]; dirty: [value: boolean]; pending: [value: boolean]; renewed: [] }>()
const scope = new AbortController()
const view = ref<RenewalView>()
const editing = ref<{ policy?: RenewalPolicy }>()
const loading = ref(false)
const writing = ref(false)
const error = ref('')
const feedback = ref<HTMLElement>()
watch(error, value => { if (value) feedback.value?.focus() }, { flush: 'post' })
const policy = computed(() => view.value?.policy)
const http = computed(() => policy.value?.provider === 'http01')
const legacyDns = computed(() => !!policy.value && !http.value && !policy.value.credential_id)
const maxRetries = computed(() => policy.value?.options?.max_retries ?? defaultMaxRetries)
const dateTime = (timestamp: number | null) => formatDateTime(timestamp)
const exhausted = computed(() => policy.value?.status === 'exhausted')
const issueLabel = computed(() => exhausted.value ? '手动重试'
  : props.certificateUploadedAt == null ? '立即签发' : '立即重签')
const cooldownEnd = ref<number>()
watch([() => policy.value?.last_attempt_at, () => props.active], ([last, active], _, cleanup) => {
  const until = last ? last * 1000 + 300_000 : 0
  const wait = until - Date.now()
  cooldownEnd.value = undefined
  if (!active || wait <= 0) return
  cooldownEnd.value = until
  const timer = window.setTimeout(() => { cooldownEnd.value = undefined }, wait)
  cleanup(() => window.clearTimeout(timer))
}, { immediate: true })
const policyStatus = computed(() => {
  const status = policy.value?.status
  return status && Object.hasOwn(statuses, status) ? statuses[status] : { label: '未知签发状态' }
})
let readRequest: AbortController | undefined
let reportedSuccess: number | undefined

const statuses: Record<RenewalPolicy['status'], { label: string; color?: string }> = {
  idle: { label: '等待签发' },
  scheduled: { label: '已排期', color: 'blue' },
  running: { label: '正在签发', color: 'processing' },
  succeeded: { label: '签发成功', color: 'green' },
  failed: { label: '签发失败', color: 'red' },
  exhausted: { label: '自动重试已用完', color: 'red' },
}
const failureLabels: Record<string, string> = {
  credential: 'DNS 凭据无效，请检查权限或替换凭据。',
  provider: 'DNS 服务商或 ACME 签发失败，请检查域名的 DNS 配置和服务商权限。',
  timeout: '签发超时，请检查 DNS 记录传播情况。',
  certificate: '签发结果校验失败。',
  unavailable: '签发服务暂不可用。',
}

function applyView(next: RenewalView) {
  view.value = next
  const success = next.policy?.last_success_at
  if (success && success > (props.certificateUploadedAt ?? 0) && success !== reportedSuccess) {
    reportedSuccess = success
    emit('renewed')
  }
}

function errorText(reason: unknown, fallback: string) {
  return reason instanceof ApiError ? reason.message : fallback
}

function cancelRead() {
  readRequest?.abort()
  readRequest = undefined
  loading.value = false
}

async function load(background = false) {
  if (writing.value || (readRequest && (background || loading.value))) return
  cancelRead()
  const request = new AbortController()
  readRequest = request
  loading.value = !background
  try {
    const next = await readRenewal(props.host, AbortSignal.any([scope.signal, request.signal]))
    if (scope.signal.aborted || request.signal.aborted) return
    applyView(next)
    if (!background) error.value = ''
  } catch (reason) {
    if (!scope.signal.aborted && !request.signal.aborted && !background) {
      error.value = errorText(reason, '读取续签配置失败，请重试。')
    }
  } finally {
    if (readRequest === request) {
      readRequest = undefined
      loading.value = false
    }
  }
}

watch(() => props.active, active => {
  if (active) void load()
  else cancelRead()
}, { immediate: true })
watch([editing, () => props.canManage], ([editor, canManage]) => {
  if (!editor || !canManage) emit('dirty', false)
})

const pending = computed(() => Boolean(view.value?.available && policy.value?.enabled
  && (policy.value.status === 'scheduled' || policy.value.status === 'running')))
watch(pending, value => emit('pending', value))
watch([() => props.active, pending, writing], ([active, waiting, saving], _, cleanup) => {
  if (!active || saving || !waiting) return
  const timer = window.setInterval(() => void load(true), 5000)
  cleanup(() => window.clearInterval(timer))
}, { immediate: true })

// 等待下一次重试时只在到期后读取一次策略，避免数小时的无效轮询。
watch([() => props.active, view, writing], ([active, current, saving], _, cleanup) => {
  const saved = current?.policy
  if (!active || saving || !current?.available || !saved?.enabled || saved.status !== 'failed' || !saved.next_attempt_at) return
  const delay = Math.max(5000, saved.next_attempt_at * 1000 - Date.now())
  const timer = window.setTimeout(() => void load(true), delay)
  cleanup(() => window.clearTimeout(timer))
})

onBeforeUnmount(() => scope.abort())

async function mutate(action: () => Promise<void>, fallback: string) {
  if (!props.canManage || writing.value || scope.signal.aborted) return
  cancelRead()
  error.value = ''
  writing.value = true
  emit('busy', true)
  try {
    await action()
  } catch (reason) {
    if (!scope.signal.aborted) error.value = errorText(reason, fallback)
  } finally {
    if (!scope.signal.aborted) {
      writing.value = false
      emit('busy', false)
    }
  }
}

function edit() {
  error.value = ''
  editing.value = { policy: policy.value ?? undefined }
}

function cancelEdit() {
  error.value = ''
  editing.value = undefined
}

function save(input: RenewalWrite) {
  return mutate(async () => {
    const next = await saveRenewal(props.host, input, scope.signal)
    if (scope.signal.aborted) return
    if (!next.policy || next.policy.provider !== input.provider
      || (next.policy.credential_id ?? undefined) !== input.credential_id) {
      throw new ApiError(409, '服务端返回的验证方式或 DNS 凭据与提交内容不一致，请重新打开核对')
    }
    applyView(next)
    editing.value = undefined
    message.success('续签配置已保存')
  }, '保存续签配置失败，请重试。')
}

function run() {
  const saved = policy.value
  if (!view.value?.available || !saved?.enabled || legacyDns.value || cooldownEnd.value || saved.status === 'running' || saved.status === 'scheduled') return
  return mutate(async () => {
    const next = await runRenewal(props.host, saved.revision, scope.signal)
    if (scope.signal.aborted) return
    applyView(next)
    message.success(saved.status === 'exhausted' ? '已提交手动重试，开始新一轮签发' : '签发任务已提交')
  }, '提交签发任务失败，请重试。')
}

function remove() {
  const saved = policy.value
  if (!saved || writing.value) return
  Modal.confirm({
    title: '删除自动续签配置？',
    content: '后续签发将停止，当前证书可使用至其到期。',
    centered: true, autoFocusButton: 'cancel', maskClosable: false,
    okText: '删除', okType: 'danger', cancelText: '取消',
    onOk: () => mutate(async () => {
      const result = await deleteRenewal(props.host, saved.revision, scope.signal)
      if (scope.signal.aborted) return
      if (result.deleted && view.value) {
        applyView({ available: view.value.available, policy: null })
        message.success('续签配置已删除')
      }
    }, '删除续签配置失败，请重试。'),
  })
}
</script>

<template>
  <section class="renewal-panel" aria-label="自动签发与续签" :aria-busy="loading || writing">
    <div v-if="error" ref="feedback" tabindex="-1"><a-alert type="error" show-icon :message="error" /></div>
    <a-spin v-if="loading && !view" />
    <a-button v-else-if="!view" class="renewal-retry" :loading="loading" @click="load()">重试</a-button>
    <template v-else>
      <a-alert v-if="!view.available" type="info" show-icon message="服务端尚未启用 ACME 签发" />
      <DomainRenewalEditor v-if="editing && canManage" :host="host" :policy="editing.policy" :available="view.available" :busy="writing"
        :other-hosts="otherHosts" :has-certificate="certificateUploadedAt != null"
        @save="save" @cancel="cancelEdit" @dirty="emit('dirty', $event)" />
      <template v-else>
        <dl v-if="policy" class="compact-card__facts renewal-details" aria-live="polite">
          <div><dt>签发机构</dt><dd>{{ policy.options?.authority ? issuerInfo(policy.options.authority.issuer).label : '继承全局设置' }}</dd></div>
          <div><dt>私钥算法</dt><dd>{{ policy.options?.key_algorithm ?? 'EC384' }}</dd></div>
          <div v-if="policy.options?.additional_domains?.length" class="extra-hosts">
            <dt>附加域名</dt><dd>{{ policy.options.additional_domains.join('、') }}</dd>
          </div>
          <div><dt>验证方式</dt><dd>{{ http ? 'HTTP-01' : 'DNS-01' }}</dd></div>
          <div v-if="policy.provider !== 'http01'">
            <dt>DNS 凭据</dt>
            <dd>{{ policy.credential_id || '尚未关联' }}（{{ dnsProviders[policy.provider]?.label ?? '未知服务商' }}）</dd>
          </div>
          <div><dt>续签时间</dt><dd>到期前 {{ policy.renew_before_days ?? 10 }} 天</dd></div>
          <div><dt>自动续签</dt><dd>{{ policy.enabled ? '已启用' : '已停用' }}</dd></div>
          <div><dt>失败后自动重试</dt><dd>{{ maxRetries ? '最多 ' + maxRetries + ' 次' : '不自动重试' }}</dd></div>
          <div><dt>连续失败</dt><dd>{{ policy.failure_count == null ? '—' : policy.failure_count + ' 次' }}</dd></div>
          <div><dt>执行状态</dt><dd><a-tag :color="policyStatus.color">{{ policyStatus.label }}</a-tag></dd></div>
          <div><dt>最近尝试</dt><dd>{{ dateTime(policy.last_attempt_at) }}</dd></div>
          <div><dt>最近签发</dt><dd>{{ dateTime(policy.last_success_at) }}</dd></div>
          <div><dt>下次尝试</dt><dd>{{ exhausted ? '等待手动重试' : dateTime(policy.next_attempt_at) }}</dd></div>
          <div><dt>联系邮箱</dt><dd>{{ policy.email }}</dd></div>
        </dl>
        <p v-else class="compact-empty">尚未配置自动签发。{{ host.startsWith('*.') ? '通配域名需通过 DNS-01 验证。' : '可通过 DNS-01 或 HTTP-01 验证域名所有权。' }}</p>
        <a-alert v-if="legacyDns" type="warning" show-icon message="旧配置尚未关联 DNS 凭据。请在续签配置中选择凭据并保存。" />
        <a-alert v-if="policy?.last_error" type="warning" show-icon
          :description="exhausted ? '本轮签发已停止。排查原因后，可由管理员手动重试，开始新一轮签发。' : undefined"
          :message="http && ['provider', 'timeout'].includes(policy.last_error) ? '请检查域名解析和公网 80 端口的验证路径。'
            : failureLabels[policy.last_error] ?? '签发失败，请检查续签配置。'" />
        <span v-if="canManage && policy?.enabled && cooldownEnd && policy.status !== 'scheduled' && policy.status !== 'running'">
          手动签发需间隔 5 分钟，{{ formatDateTime(cooldownEnd, 'milliseconds') }} 后可再次提交。
        </span>
        <div class="renewal-actions">
          <a-button :loading="loading" :disabled="writing" @click="load()">刷新状态</a-button>
          <a-button v-if="canManage" :type="policy ? 'default' : 'primary'" :disabled="writing || loading" @click="edit">
            {{ policy ? '编辑续签配置' : '配置签发' }}
          </a-button>
          <a-button v-if="canManage && view.available && policy?.enabled" type="primary"
            :disabled="loading || writing || legacyDns || !!cooldownEnd || policy.status === 'running' || policy.status === 'scheduled'" @click="run">
            {{ issueLabel }}
          </a-button>
          <a-button v-if="canManage && policy" danger type="text" :disabled="writing || loading" @click="remove">
            删除续签配置
          </a-button>
        </div>
      </template>
    </template>
  </section>
</template>

<style scoped>
.renewal-panel { display: flex; flex-direction: column; gap: 16px; }
.renewal-retry { align-self: flex-start; }
.renewal-details {
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
  margin: 0;
  padding: 14px 16px;
  border: 1px solid var(--console-border);
  border-radius: 10px;
}
.renewal-details dd { margin-block-start: 4px; overflow-wrap: anywhere; }
.renewal-details :deep(.ant-tag) { margin-inline-end: 0; white-space: normal; }
.extra-hosts { grid-column: 1 / -1; max-height: 120px; overflow: auto; overflow-wrap: anywhere; }
.renewal-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
@media (max-width: 480px) {
  .renewal-details { gap: 12px; padding: 12px; }
}
</style>
