<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { Checkbox as ACheckbox, Radio as ARadio, RadioGroup as ARadioGroup, Switch as ASwitch, Tabs as ATabs, TabPane as ATabPane } from 'ant-design-vue'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import { api, ApiError } from '../api'
import { credentialApi } from '../accounts/credential-api'
import { channelLabels, type Channel, type ChannelKind } from './api'
import { templateFormatLabels, templateFormats } from './templates/presentation'

const props = defineProps<{ existing: Channel | null; modal?: boolean }>()
const emit = defineEmits<{ close: []; saved: [] }>()
const current = props.existing
const tab = ref('basic')
const busy = ref(false)
const error = ref('')
const editingConfig = ref(!current)
const draft = reactive({
  name: current?.name ?? '', kind: current?.kind ?? 'webhook' as ChannelKind,
  enabled: current?.enabled ?? true, url: '', signature: '', keyword: '',
  host: '', mode: 'tls', sender: '', senderName: '', replyTo: '', recipients: '', username: '', password: '',
  headerName: '', headerValue: '', responseField: '', responseCode: 0,
  mentions: '', mentionAll: false,
})
const types = Object.entries(channelLabels).map(([value, label]) => ({ value, label }))
const canSign = computed(() => ['webhook', 'dingtalk', 'feishu'].includes(draft.kind))
const canMention = computed(() => draft.kind === 'dingtalk')
const emailFields = computed(() => ({
  host: draft.host.trim(), mode: draft.mode, sender: draft.sender.trim(),
  recipients: draft.recipients.split(/[\s,，]+/).filter(Boolean),
  sender_name: draft.senderName.trim() || undefined, reply_to: draft.replyTo.trim() || undefined,
  username: draft.username || undefined, password: draft.password || undefined,
}))
const urlFields = computed(() => ({
  url: draft.url.trim(), signing_secret: canSign.value ? draft.signature || undefined : undefined,
  keyword: draft.kind === 'dingtalk' ? draft.keyword.trim() || undefined : undefined,
  mentions: canMention.value ? draft.mentions.split(/[\s,，]+/).filter(Boolean) : undefined,
  mention_all: canMention.value ? draft.mentionAll : undefined,
  headerName: draft.kind === 'webhook' ? draft.headerName.trim() : undefined,
  headerValue: draft.kind === 'webhook' ? draft.headerValue : undefined,
  response_code_field: draft.kind === 'webhook' ? draft.responseField.trim() || undefined : undefined,
  response_code_value: draft.kind === 'webhook' && draft.responseField.trim() ? draft.responseCode : undefined,
}))
const basic = computed(() => ({ name: draft.name.trim(), kind: draft.kind, enabled: draft.enabled }))
const draftSignature = () => JSON.stringify({
  ...basic.value,
  config: editingConfig.value ? draft.kind === 'email' ? emailFields.value : urlFields.value : undefined,
})
const initialDraft = draftSignature()
const dirty = computed(() => draftSignature() !== initialDraft)
const urlHints: Partial<Record<ChannelKind, string>> = {
  dingtalk: '粘贴自定义机器人的 Webhook 地址，其中应包含 access_token。',
  wecom: '粘贴群机器人的 Webhook 地址，其中应包含 key。',
  feishu: '粘贴自定义机器人的 Webhook 地址。',
  webhook: '填写接收通知的 HTTPS 地址。',
}
const encoder = new TextEncoder()
const mailboxLocal = /^[A-Za-z0-9!#$%&'*+\-/=?^_{|}~]+$/u
const mailboxDomainLabel = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/u

function validEmail(value: string) {
  const [local, domain, remainder] = value.split('@')
  return value.length <= 254 && Boolean(local && local.length <= 64 && local.split('.').every(part => mailboxLocal.test(part))
    && domain?.includes('.') && domain.split('.').every(part => mailboxDomainLabel.test(part)) && remainder === undefined)
}

class ChannelFormError extends Error {}

watch(editingConfig, replacing => {
  if (current && !replacing) draft.kind = current.kind
})

function configuration() {
  if (draft.kind === 'email') {
    const fields = emailFields.value
    const { recipients } = fields
    if (!fields.host) throw new ChannelFormError('请输入 SMTP 主机，例如 smtp.example.com')
    if (!validEmail(fields.sender)) throw new ChannelFormError('请输入有效的发件邮箱')
    if (fields.reply_to && !validEmail(fields.reply_to)) throw new ChannelFormError('请输入有效的回复邮箱，或留空')
    if (recipients.length < 1 || recipients.length > 20) throw new ChannelFormError('请填写 1 至 20 个收件邮箱')
    if (!recipients.every(validEmail) || new Set(recipients.map(address => address.toLowerCase())).size !== recipients.length) {
      throw new ChannelFormError('请检查收件邮箱格式，并移除重复地址')
    }
    if (Boolean(fields.username) !== Boolean(fields.password)) throw new ChannelFormError('请同时填写 SMTP 用户名与密码，或全部留空')
    return fields
  }
  const { headerName, headerValue, ...fields } = urlFields.value
  let url: URL
  try {
    url = new URL(fields.url)
  } catch {
    throw new ChannelFormError('请输入有效的渠道 URL')
  }
  if (url.protocol !== 'https:' && !(draft.kind === 'webhook' && url.protocol === 'http:')) {
    throw new ChannelFormError('请填写 HTTPS 渠道 URL')
  }
  if (url.username || url.password || url.hash || (url.protocol === 'https:' && url.port)) {
    throw new ChannelFormError('请使用 HTTPS 443 地址，不要添加用户名、密码或 URL 片段')
  }
  if (headerValue && !headerName) {
    throw new ChannelFormError('请输入自定义请求头名称')
  }
  if (fields.response_code_field) {
    if (!/^[A-Za-z0-9_-]{1,64}$/u.test(fields.response_code_field)) {
      throw new ChannelFormError('响应业务码字段须填写 1 至 64 个英文字母、数字、下划线或短横线')
    }
    if (!Number.isSafeInteger(fields.response_code_value)) throw new ChannelFormError('请输入整数作为成功业务码')
  }
  return {
    ...fields,
    headers: headerName ? { [headerName]: headerValue } : undefined,
  }
}

async function save() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    if (!basic.value.name) {
      tab.value = 'basic'
      throw new ChannelFormError('请输入渠道名称')
    }
    if (encoder.encode(basic.value.name).length > 120 || /\p{Cc}/u.test(basic.value.name)) {
      tab.value = 'basic'
      throw new ChannelFormError('请输入不超过 120 字节的单行渠道名称')
    }
    let config: ReturnType<typeof configuration> | undefined
    if (editingConfig.value) {
      try {
        config = configuration()
      } catch (reason) {
        tab.value = 'connection'
        throw reason
      }
    }
    const path = '/notification-channels' + (current ? `/${encodeURIComponent(current.id)}` : '')
    const method = current ? 'PUT' : 'POST'
    const change = {
      ...basic.value, config, revision: current?.revision,
    }
    if (config) await credentialApi(path, method, change)
    else await api(path, method, change)
    emit('saved')
  } catch (reason) {
    error.value = reason instanceof ChannelFormError || reason instanceof ApiError
      ? reason.message : '无法保存通知渠道，请稍后重试'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <BusinessDrawer :title="current ? '编辑通知渠道' : '新建通知渠道'" :description="current?.name" :modal="modal" :dirty="dirty"
    :width="640" :busy="busy" @close="emit('close')">
    <a-alert v-if="error" class="channel-error" :message="error" type="error" show-icon />
    <a-form class="channel-form" layout="vertical" :model="draft" :disabled="busy" @finish="save">
      <a-tabs v-model:active-key="tab">
        <a-tab-pane key="basic" tab="基本信息">
          <a-form-item label="渠道名称" name="name" required><a-input v-model:value="draft.name" :maxlength="120" /></a-form-item>
          <div class="channel-fields">
            <a-form-item label="渠道类型" name="kind" required><a-select v-model:value="draft.kind" :options="types" :disabled="Boolean(current) && !editingConfig" /></a-form-item>
            <a-form-item label="模板格式"><span class="channel-format">{{ templateFormatLabels[templateFormats[draft.kind]] }}</span></a-form-item>
          </div>
          <a-form-item label="启用渠道" name="enabled"><a-switch v-model:checked="draft.enabled" /></a-form-item>
        </a-tab-pane>
        <a-tab-pane key="connection" tab="连接配置">
          <a-form-item v-if="current" label="连接配置" extra="启用后须重新输入完整配置。已保存的凭据不会回显。">
            <a-checkbox v-model:checked="editingConfig">替换连接配置</a-checkbox>
          </a-form-item>
          <template v-if="editingConfig && draft.kind === 'email'">
            <div class="channel-fields">
              <a-form-item label="SMTP 主机" name="host" required>
                <a-input v-model:value="draft.host" placeholder="smtp.example.com" />
              </a-form-item>
              <a-form-item label="加密方式" name="mode">
                <a-radio-group v-model:value="draft.mode">
                  <a-radio value="tls">TLS 465</a-radio>
                  <a-radio value="starttls">STARTTLS 587</a-radio>
                </a-radio-group>
              </a-form-item>
            </div>
            <div class="channel-fields">
              <a-form-item label="发件人" name="sender" required><a-input v-model:value="draft.sender" /></a-form-item>
              <a-form-item label="发件人显示名称" name="senderName"><a-input v-model:value="draft.senderName" :maxlength="120" /></a-form-item>
            </div>
            <a-form-item label="回复地址" name="replyTo"><a-input v-model:value="draft.replyTo" type="email" /></a-form-item>
            <a-form-item label="收件人" name="recipients" required extra="可用逗号或换行分隔，最多 20 位。"><a-textarea v-model:value="draft.recipients" :rows="2" /></a-form-item>
            <div class="channel-fields">
              <a-form-item label="SMTP 用户名" name="username" :required="Boolean(draft.password)"><a-input v-model:value="draft.username" autocomplete="off" /></a-form-item>
              <a-form-item label="SMTP 密码" name="password" :required="Boolean(draft.username)"><a-input-password v-model:value="draft.password" autocomplete="new-password" /></a-form-item>
            </div>
          </template>
          <template v-else-if="editingConfig">
            <a-form-item label="渠道 URL" name="url" required :extra="urlHints[draft.kind]">
              <a-input-password v-model:value="draft.url" autocomplete="off" placeholder="https://" />
            </a-form-item>
            <div v-if="canSign" :class="{ 'channel-fields': draft.kind === 'dingtalk' }">
              <a-form-item label="签名密钥" name="signature">
                <a-input-password v-model:value="draft.signature" autocomplete="new-password" />
              </a-form-item>
              <a-form-item v-if="draft.kind === 'dingtalk'" label="机器人关键词" name="keyword">
                <a-input v-model:value="draft.keyword" />
              </a-form-item>
            </div>
            <template v-if="canMention">
              <a-form-item label="提醒对象" name="mentions" extra="可使用逗号或换行分隔多个成员。">
                <a-textarea v-model:value="draft.mentions" :rows="2" />
              </a-form-item>
              <a-form-item label="提醒全员" name="mentionAll"><a-switch v-model:checked="draft.mentionAll" /></a-form-item>
            </template>
            <template v-if="draft.kind === 'webhook'">
              <a-form-item label="自定义请求头名称" name="headerName" :required="Boolean(draft.headerValue)"><a-input v-model:value="draft.headerName" placeholder="Authorization 或 X-…" /></a-form-item>
              <a-form-item v-if="draft.headerName.trim() || draft.headerValue" label="自定义请求头内容" name="headerValue"><a-input-password v-model:value="draft.headerValue" autocomplete="off" /></a-form-item>
              <a-form-item label="响应业务码字段" name="responseField"><a-input v-model:value="draft.responseField" placeholder="留空时使用 HTTP 状态" /></a-form-item>
              <a-form-item v-if="draft.responseField.trim()" label="成功业务码" name="responseCode" required><a-input-number v-model:value="draft.responseCode" :precision="0" /></a-form-item>
            </template>
          </template>
        </a-tab-pane>
      </a-tabs>
    </a-form>
    <template #footer="{ requestClose }">
      <a-button :disabled="busy" @click="requestClose">取消</a-button>
      <a-button type="primary" :loading="busy" @click="save">保存</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.channel-error { margin-block-end: 16px; }
.channel-fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); column-gap: 20px; }
.channel-form :deep(.ant-form-item) { margin-block-end: 20px; }
.channel-form :deep(.ant-radio-group) { display: flex; flex-wrap: wrap; gap: 8px 12px; }
.channel-form :deep(.ant-radio-wrapper) { margin-inline-end: 0; }
.channel-format { color: var(--console-muted); }

@media (max-width: 560px) {
  .channel-fields { grid-template-columns: minmax(0, 1fr); }
}
</style>
