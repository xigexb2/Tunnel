<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError } from '../../api'
import { formatDateTime } from '../../display/date-time'
import { bindingProblem, useBindingVerification } from './useBindingVerification'
import {
  getPublicCertificates, removePublicCertificates, replaceCertificateBinding,
  type PublicCertificate, type PublicCertificateDeleteResult,
} from './certificate-api'

const props = defineProps<{ targets: PublicCertificate[]; certificates: PublicCertificate[] }>()
const emit = defineEmits<{ close: []; sync: [rows: PublicCertificate[]] }>()
const scope = new AbortController()
const rows = shallowRef(props.certificates)
const remaining = shallowRef(props.targets)
const selected = new Set(props.targets.map(row => row.id))
const blocked = shallowRef<PublicCertificateDeleteResult['blocked']>([])
const busy = ref<'read' | 'bind' | 'remove'>()
const verified = ref(false)
const error = ref('')
const notice = ref('')
const action = shallowRef<{ source: PublicCertificate; host: string; replace: boolean }>()
const replacement = ref<string>()
const actionError = ref('')
const catalogue = computed(() => new Map(rows.value.map(row => [row.id, row] as const)))
const { check, issue, hint } = useBindingVerification(() => action.value?.host ?? '',
  () => action.value?.replace && replacement.value ? catalogue.value.get(replacement.value) : undefined)
watch(replacement, () => { actionError.value = '' })

// 按选择时的证书分组。并发删除后仍能显示原名称，服务端内部标识只用于匹配。
const groups = computed(() => remaining.value.map(original => {
  const current = catalogue.value.get(original.id)
  const issues = blocked.value.filter(item => item.id === original.id)
  const missing = !current || issues.some(item => item.reason === 'not_found')
  const reasons = new Set<string>()
  const hosts = new Set(current?.domain_hosts ?? [])
  if (missing) reasons.add('该证书已不存在，请关闭弹窗并核对列表。')
  else {
    if (current.owner !== original.owner) reasons.add('所属账号已变化，请关闭后重新选择。')
    if (current.status === 'running' || current.status === 'queued') reasons.add('签发任务未结束，请等待任务完成后刷新。')
    if (current.domain_count > hosts.size) reasons.add('关联域名信息不完整，请刷新后核对。')
    for (const issue of issues) {
      if (issue.reason === 'changed') reasons.add('证书或关联已变化，请刷新后重新核对。')
      for (const item of issue.blockers ?? []) {
        if (item.kind === 'domain_binding' && item.resource.includes('.')) hosts.add(item.resource)
        else if (item.kind === 'history') reasons.add('仍有历史版本引用，请先联系管理员核对历史记录。')
        else if (item.kind === 'issuance') reasons.add('签发任务未结束，请等待任务完成后刷新。')
      }
    }
    if (issues.length && !hosts.size && !reasons.size) reasons.add('当前无法删除，请刷新后核对证书使用情况。')
  }
  return { row: current ?? original, hosts: missing ? [] : [...hosts], reasons: [...reasons], missing }
}))
const domainCount = computed(() => groups.value.reduce((sum, group) => sum + group.hosts.length, 0))
const ids = computed(() => groups.value.filter(group => !group.missing).map(group => group.row.id))
const ready = computed(() => verified.value && !busy.value && !action.value && !!ids.value.length
  && !domainCount.value && !groups.value.some(group => !group.missing && group.reasons.length))

function eligible(row: PublicCertificate) {
  return !selected.has(row.id) && row.owner === action.value?.source.owner && !bindingProblem(row)
}
const choices = computed(() => rows.value.filter(eligible).map(row => ({
  label: row.name + '（到期时间 ' + formatDateTime(row.expires_at) + '）', value: row.id,
})))

function sync(items: PublicCertificate[]) {
  rows.value = items
  emit('sync', items)
}

async function read() {
  verified.value = false
  try {
    const result = await getPublicCertificates(scope.signal)
    if (scope.signal.aborted) return
    sync(result.items)
    verified.value = true
  } catch {
    if (!scope.signal.aborted) error.value += ' 未能核对最新关联，请刷新后再操作。'
  }
}

async function refresh() {
  if (busy.value || action.value) return
  busy.value = 'read'
  error.value = ''
  notice.value = ''
  await read()
  if (verified.value) blocked.value = []
  busy.value = undefined
}

function edit(source: PublicCertificate, host: string, replace: boolean) {
  if (busy.value || !verified.value || action.value) return
  actionError.value = ''
  replacement.value = undefined
  action.value = { source, host, replace }
}

async function changeBinding() {
  const current = action.value
  if (!current || busy.value || !verified.value) return
  const { source, host, replace } = current
  const target = replacement.value ? catalogue.value.get(replacement.value) : undefined
  if (replace && (!target || !eligible(target))) {
    actionError.value = '请选择仍然有效的证书，或返回刷新列表。'
    return
  }
  const next = replace && target ? target.id : null
  busy.value = 'bind'
  error.value = ''
  actionError.value = ''
  notice.value = ''
  try {
    if (replace && !await check()) {
      busy.value = undefined
      return
    }
    if (scope.signal.aborted || current !== action.value || (replace && next !== replacement.value)) return
    const result = await replaceCertificateBinding(host, source.id, next, scope.signal)
    if (scope.signal.aborted) return
    if (!result.changed || result.host !== host || result.certificate_id !== next) {
      error.value = '未能确认域名关联变更，请核对当前关联。'
    }
  } catch (reason) {
    if (scope.signal.aborted) return
    if (reason instanceof ApiError && [400, 403, 422, 429].includes(reason.status) && replace) {
      actionError.value = reason.message || '证书校验失败，请重新选择或稍后重试。'
      busy.value = undefined
      return
    }
    error.value = reason instanceof ApiError && reason.status === 409
      ? '证书或域名关联已变化，请核对后再操作。' : '未能确认域名关联变更，请核对后再操作。'
  }
  action.value = undefined
  await read()
  if (verified.value) {
    blocked.value = blocked.value.filter(item => item.id !== source.id)
    const actual = rows.value.find(row => row.domain_hosts?.includes(host))
    if (!error.value && (actual?.id ?? null) !== next) error.value = '复查时发现域名关联已变化，请核对后再操作。'
    if (!error.value) notice.value = host + (next ? ' 已更换为「' + target?.name + '」。' : ' 已解绑。') + '原证书尚未删除。'
  }
  busy.value = undefined
}

async function remove() {
  if (!ready.value) return
  const requested = new Set(ids.value)
  busy.value = 'remove'
  error.value = ''
  notice.value = ''
  try {
    const revisions = Object.fromEntries(groups.value.filter(group => !group.missing)
      .map(({ row }) => [row.id, row.revision]))
    const result = await removePublicCertificates(revisions, scope.signal)
    if (scope.signal.aborted) return
    const refused = new Set(result.blocked.map(item => item.id))
    if (result.deleted !== requested.size - refused.size || [...refused].some(id => !requested.has(id))) {
      throw new Error('删除结果与请求不一致')
    }
    blocked.value = result.blocked
    remaining.value = remaining.value.filter(item => refused.has(item.id))
    sync(rows.value.filter(row => !requested.has(row.id) || refused.has(row.id)))
    if (!refused.size) {
      message.success('已删除 ' + result.deleted + ' 张SSL证书')
      emit('close')
      return
    }
    notice.value = '已删除 ' + result.deleted + ' 张，以下 ' + refused.size + ' 张未删除，请处理后重新确认。'
  } catch (reason) {
    if (scope.signal.aborted) return
    error.value = reason instanceof ApiError && reason.status === 409
      ? '证书仍被引用或已变化，请重新核对关联。' : '未能确认删除结果，请核对最新列表后再操作。'
  }
  await read()
  busy.value = undefined
}

onBeforeUnmount(() => scope.abort())
void refresh()
</script>

<template>
  <a-modal :open="true" centered title="删除SSL证书" :width="700" :mask-closable="false"
    :closable="!busy && !action" :keyboard="!busy && !action" @cancel="!busy && !action && emit('close')">
    <div class="removal">
      <a-alert v-if="error" :message="error" type="error" show-icon />
      <a-alert v-if="notice" :message="notice" type="info" show-icon />
      <p v-if="domainCount">仍有 {{ domainCount }} 个关联域名。请逐个更换证书或解绑，完成后再确认删除。</p>
      <p v-else-if="ready">以下证书已无关联域名。删除后无法恢复，请确认已备份证书和私钥。</p>
      <p v-else-if="busy === 'read'" role="status">正在核对证书和域名关联…</p>
      <div class="groups">
        <section v-for="{ row, hosts, reasons } in groups" :key="row.id">
          <div class="line">
            <strong>{{ row.name }}</strong><span>账号 {{ row.owner }}</span>
            <span v-if="!reasons.length">{{ hosts.length ? hosts.length + ' 个关联域名' : '无关联域名' }}</span>
          </div>
          <p v-for="reason in reasons" :key="reason" class="problem">{{ reason }}</p>
          <div v-for="host in hosts" :key="host" class="line domain">
            <span>{{ host }}</span>
            <a-button type="link" size="small" :disabled="!!busy || !verified || !!reasons.length"
              :aria-label="'更换证书 ' + host" @click="edit(row, host, true)">更换证书</a-button>
            <a-button type="link" size="small" danger :disabled="!!busy || !verified || !!reasons.length"
              :aria-label="'解绑 ' + host" @click="edit(row, host, false)">解绑</a-button>
          </div>
        </section>
      </div>
      <p v-if="domainCount" class="hint">域名、路由和独立续签策略会保留。关联变更立即生效，关闭弹窗不会撤销。</p>
    </div>
    <template #footer>
      <div class="footer">
        <a-button :disabled="!!busy" @click="emit('close')">关闭</a-button>
        <a-button :loading="busy === 'read'" :disabled="!!busy" @click="refresh">刷新关联</a-button>
        <a-button type="primary" danger :loading="busy === 'remove'" :disabled="!ready" @click="remove">
          确认删除{{ ids.length ? ' ' + ids.length + ' 张证书' : '' }}
        </a-button>
      </div>
    </template>
  </a-modal>
  <a-modal v-if="action" :open="true" centered :title="action.replace ? '更换域名证书' : '确认解绑证书？'"
    :closable="!busy" :keyboard="!busy" :mask-closable="false" :confirm-loading="busy === 'bind'"
    :ok-text="action.replace ? '确认更换' : '确认解绑'" cancel-text="取消" :cancel-button-props="{ disabled: !!busy }"
    :ok-button-props="{ danger: !action.replace, disabled: action.replace && !replacement }"
    @ok="changeBinding" @cancel="!busy && (action = undefined)">
    <div class="removal">
      <p>域名 <strong>{{ action.host }}</strong> 当前关联「{{ action.source.name }}」。</p>
      <template v-if="action.replace">
        <a-select v-model:value="replacement" aria-label="替换证书" placeholder="选择同账号下的有效证书"
          :options="choices" show-search option-filter-prop="label" :disabled="!!busy || !choices.length" />
        <p v-if="replacement" role="status" :class="{ problem: issue }">{{ hint }}</p>
        <p v-else-if="choices.length">选择后会核对实际证书是否覆盖此域名。点击确认更换后生效。</p>
        <p v-else>该账号暂无其他可用证书。请先签发或上传覆盖此域名的有效证书，允许关联后再试。</p>
      </template>
      <a-alert v-else type="warning" show-icon message="解绑会停用该证书为此域名部署的副本，可能导致 HTTPS 访问中断。"
        description="域名、路由和独立续签策略会保留。建议优先更换证书。解绑不会删除原证书。" />
      <a-alert v-if="actionError" type="error" show-icon :message="actionError" />
    </div>
  </a-modal>
</template>

<style scoped>
.removal { display: grid; grid-template-columns: minmax(0, 1fr); gap: 12px; overflow-wrap: anywhere; }
.groups { max-block-size: min(44vh, 430px); overflow: auto; overscroll-behavior: contain; }
section { padding: 10px; background: var(--console-surface-muted); border-radius: 8px; }
section + section { margin-top: 8px; }
.line, .footer { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.domain { margin-top: 8px; border-top: 1px solid var(--console-border); padding-top: 6px; }
strong, .domain span { flex: 1 1 130px; min-inline-size: 0; }
.footer { justify-content: flex-end; }
p { margin: 0; }
.problem { margin-top: 6px; color: var(--console-danger); }
.hint { color: var(--console-muted); font-size: 12px; }
</style>
