<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { Checkbox as ACheckbox, Radio as ARadio, RadioGroup as ARadioGroup, Switch as ASwitch, Tabs as ATabs, TabPane as ATabPane } from 'ant-design-vue'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import { api } from '../api'
import { channelLabels, type Channel, type ChannelKind } from './api'

const props = defineProps<{ existing: Channel | null }>()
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
  format: 'text' as 'text' | 'markdown', mentions: '', mentionAll: false,
})
const types = Object.entries(channelLabels).map(([value, label]) => ({ value, label }))
const canSign = computed(() => ['webhook', 'dingtalk', 'feishu'].includes(draft.kind))
const supportsMarkdown = computed(() => draft.kind === 'wecom')
const supportsMentions = computed(() => draft.kind === 'dingtalk' || draft.kind === 'wecom')
const format = computed(() => supportsMarkdown.value ? draft.format : 'text')
const canMention = computed(() => supportsMentions.value && format.value === 'text')
const urlHints: Partial<Record<ChannelKind, string>> = {
  dingtalk: '粘贴自定义机器人的 Webhook 地址，其中应包含 access_token。',
  wecom: '粘贴群机器人的 Webhook 地址，其中应包含 key。',
  feishu: '粘贴自定义机器人的 Webhook 地址。',
  webhook: '填写接收通知的 HTTPS 地址。',
}

watch(() => draft.kind, () => { draft.format = 'text' })
watch(editingConfig, replacing => {
  if (current && !replacing) draft.kind = current.kind
})

function configuration() {
  if (draft.kind === 'email') {
    const recipients = draft.recipients.split(/[\s,，]+/).filter(Boolean)
    if (!draft.host.trim() || !draft.sender.trim() || !recipients.length) throw new Error('请填写 SMTP 主机、发件人和收件人')
    if (Boolean(draft.username) !== Boolean(draft.password)) throw new Error('请同时填写 SMTP 用户名与密码')
    return {
      host: draft.host.trim(), mode: draft.mode, sender: draft.sender.trim(), recipients,
      sender_name: draft.senderName.trim() || undefined, reply_to: draft.replyTo.trim() || undefined,
      username: draft.username || undefined, password: draft.password || undefined,
    }
  }
  if (!draft.url.trim()) throw new Error('请输入渠道 URL')
  if (draft.kind === 'webhook' && Boolean(draft.headerName.trim()) !== Boolean(draft.headerValue)) {
    throw new Error('请同时填写自定义请求头名称和内容')
  }
  return {
    url: draft.url.trim(),
    signing_secret: canSign.value ? draft.signature || undefined : undefined,
    keyword: draft.kind === 'dingtalk' ? draft.keyword.trim() || undefined : undefined,
    format: supportsMentions.value ? format.value : undefined,
    mentions: canMention.value ? draft.mentions.split(/[\s,，]+/).filter(Boolean) : undefined,
    mention_all: canMention.value ? draft.mentionAll : undefined,
    headers: draft.kind === 'webhook' && draft.headerName.trim() ? { [draft.headerName.trim()]: draft.headerValue } : undefined,
    response_code_field: draft.kind === 'webhook' ? draft.responseField.trim() || undefined : undefined,
    response_code_value: draft.kind === 'webhook' && draft.responseField.trim() ? draft.responseCode : undefined,
  }
}

async function save() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    if (!draft.name.trim()) {
      tab.value = 'basic'
      throw new Error('请输入渠道名称')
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
    await api('/notification-channels' + (current ? `/${current.id}` : ''), current ? 'PUT' : 'POST', {
      name: draft.name.trim(), kind: draft.kind, enabled: draft.enabled,
      config, revision: current?.revision,
    })
    emit('saved')
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '保存失败'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <BusinessDrawer :title="current ? '编辑通知渠道' : '新建通知渠道'" :description="current?.name"
    :width="640" :busy="busy" @close="emit('close')">
    <a-alert v-if="error" class="channel-error" :message="error" type="error" show-icon />
    <a-form class="channel-form" layout="vertical" :model="draft" :disabled="busy" @finish="save">
      <a-tabs v-model:active-key="tab">
        <a-tab-pane key="basic" tab="基本信息">
          <a-form-item label="渠道名称" name="name" required><a-input v-model:value="draft.name" :maxlength="120" /></a-form-item>
          <a-form-item label="渠道类型" name="kind"><a-select v-model:value="draft.kind" :options="types" :disabled="Boolean(current) && !editingConfig" /></a-form-item>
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
              <a-form-item label="SMTP 用户名" name="username"><a-input v-model:value="draft.username" autocomplete="off" /></a-form-item>
              <a-form-item label="SMTP 密码" name="password"><a-input-password v-model:value="draft.password" autocomplete="new-password" /></a-form-item>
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
            <a-form-item v-if="supportsMarkdown" label="消息格式" name="format">
              <a-radio-group v-model:value="draft.format">
                <a-radio value="text">文本</a-radio>
                <a-radio value="markdown">Markdown</a-radio>
              </a-radio-group>
            </a-form-item>
            <a-form-item v-else-if="draft.kind === 'dingtalk'" label="消息格式">
              <span class="channel-format">文本</span>
            </a-form-item>
            <template v-if="canMention">
              <a-form-item label="提醒对象" name="mentions" extra="可使用逗号或换行分隔多个成员。">
                <a-textarea v-model:value="draft.mentions" :rows="2" />
              </a-form-item>
              <a-form-item label="提醒全员" name="mentionAll"><a-switch v-model:checked="draft.mentionAll" /></a-form-item>
            </template>
            <template v-if="draft.kind === 'webhook'">
              <a-form-item label="自定义请求头名称" name="headerName"><a-input v-model:value="draft.headerName" placeholder="Authorization 或 X-…" /></a-form-item>
              <a-form-item v-if="draft.headerName" label="自定义请求头内容" name="headerValue"><a-input-password v-model:value="draft.headerValue" autocomplete="off" /></a-form-item>
              <a-form-item label="响应业务码字段" name="responseField"><a-input v-model:value="draft.responseField" placeholder="留空时使用 HTTP 状态" /></a-form-item>
              <a-form-item v-if="draft.responseField" label="成功业务码" name="responseCode"><a-input-number v-model:value="draft.responseCode" :precision="0" /></a-form-item>
            </template>
          </template>
        </a-tab-pane>
      </a-tabs>
    </a-form>
    <template #footer>
      <a-button :disabled="busy" @click="emit('close')">取消</a-button>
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
