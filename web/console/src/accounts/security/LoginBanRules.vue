<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { message } from 'ant-design-vue'
import ListPagination from '../../lists/ListPagination.vue'
import { listPageSizes } from '../../lists/useListPage'
import LoginBanRuleEditor from './LoginBanRuleEditor.vue'
import LoginBanRuleTest from './LoginBanRuleTest.vue'
import { listBanRules, removeBanRule, saveBanRule, type LoginBanRule, type LoginBanRuleInput, type LoginBanRulesPage } from './ban-rules-api'

const result = ref<LoginBanRulesPage>()
const editing = ref<{ rule?: LoginBanRule }>()
const testing = ref(false)
const deletion = ref<LoginBanRule>()
const keyword = ref('')
const activeKeyword = ref('')
const status = ref('')
const formError = ref('')
const loading = ref(false)
const saving = ref(false)
const lifecycle = new AbortController()
let request: AbortController | undefined
let timer: number | undefined
const dates = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'medium' })
const dateText = (value: number | null) => value === null ? '永久' : dates.format(new Date(value * 1000))

async function load(page = result.value?.page ?? 1, size = result.value?.page_size ?? listPageSizes[0], quiet = false) {
  if (quiet && (request || saving.value || document.visibilityState !== 'visible')) return
  request?.abort()
  const current = new AbortController()
  request = current
  if (!quiet) loading.value = true
  const signal = AbortSignal.any([current.signal, lifecycle.signal])
  try {
    let next = await listBanRules(activeKeyword.value, page, size, signal)
    const last = Math.max(1, Math.ceil(next.total / next.page_size))
    if (page > last) next = await listBanRules(activeKeyword.value, last, size, signal)
    if (request === current) {
      result.value = next
      status.value = ''
    }
  } catch (error) {
    if (request === current && !quiet && !signal.aborted) status.value = error instanceof Error ? error.message : '无法读取封禁规则'
  } finally {
    if (request === current) {
      request = undefined
      loading.value = false
    }
  }
}

function search() {
  activeKeyword.value = keyword.value.trim()
  void load(1)
}

function open(rule?: LoginBanRule) {
  formError.value = ''
  editing.value = { rule }
}

function confirmRemove(rule: LoginBanRule) {
  formError.value = ''
  deletion.value = rule
}

async function mutate(operation: () => Promise<unknown>, feedback: string) {
  if (saving.value) return
  saving.value = true
  formError.value = ''
  try {
    await operation()
    if (lifecycle.signal.aborted) return
    editing.value = undefined
    deletion.value = undefined
    message.success(feedback)
    await load()
  } catch (error) {
    if (!lifecycle.signal.aborted) formError.value = error instanceof Error ? error.message : '无法保存封禁规则'
  } finally {
    saving.value = false
  }
}

const save = (input: LoginBanRuleInput) => mutate(
  () => saveBanRule(editing.value?.rule?.id, input, lifecycle.signal), '封禁规则已保存',
)

function remove() {
  const id = deletion.value?.id
  if (id) void mutate(() => removeBanRule(id, lifecycle.signal), '封禁规则已解除')
}

onMounted(() => {
  void load()
  timer = window.setInterval(() => void load(undefined, undefined, true), 15_000)
})
onUnmounted(() => {
  window.clearInterval(timer)
  lifecycle.abort()
})
</script>

<template>
  <section class="table-panel rules-panel" aria-label="封禁规则">
    <div class="rules-toolbar">
      <form role="search" class="rules-search" @submit.prevent="search">
        <a-input v-model:value="keyword" aria-label="搜索封禁规则" placeholder="搜索 IP、网段或 GeoX 规则" allow-clear />
        <a-button html-type="submit" :disabled="saving">筛选</a-button>
      </form>
      <a-space wrap>
        <a-button :loading="loading" :disabled="saving" @click="load()">刷新</a-button>
        <a-button @click="testing = true">测试</a-button>
        <a-button type="primary" :disabled="saving" @click="open()">添加规则</a-button>
      </a-space>
    </div>
    <a-alert v-if="status" :message="status" type="error" show-icon />
    <business-table :data="result?.items ?? []" :loading="loading" :row-config="{ keyField: 'id' }"
      empty-text="暂无封禁规则" :first-row="((result?.page ?? 1) - 1) * (result?.page_size ?? 10)">
      <vxe-column title="来源" field="source" min-width="180" class-name="wrap-table-cell" />
      <vxe-column title="封禁时间" min-width="170"><template #default="{ row }">{{ dateText(row.locked_at) }}</template></vxe-column>
      <vxe-column title="封禁到期" min-width="170"><template #default="{ row }">{{ dateText(row.expires_at) }}</template></vxe-column>
      <vxe-column title="操作" width="145"><template #default="{ row }">
        <a-button type="link" size="small" :disabled="saving" @click="open(row)">编辑</a-button>
        <a-button danger type="link" size="small" :disabled="saving" @click="confirmRemove(row)">解封</a-button>
      </template></vxe-column>
    </business-table>
    <ListPagination v-if="result" :page="result.page" :page-size="result.page_size" :total="result.total"
      :disabled="loading || saving" @change="load" />
  </section>
  <LoginBanRuleEditor v-if="editing" :rule="editing.rule" :busy="saving" :error="formError" @close="editing = undefined" @save="save" />
  <LoginBanRuleTest v-if="testing" :date-text="dateText" @close="testing = false" />
  <a-modal :open="!!deletion" title="解除封禁规则" :confirm-loading="saving" :closable="!saving" :mask-closable="false"
    ok-text="解封" cancel-text="取消" :cancel-button-props="{ disabled: saving }" :ok-button-props="{ danger: true }"
    @cancel="!saving && (deletion = undefined)" @ok="remove">
    <a-alert v-if="formError" :message="formError" type="error" show-icon />
    <p>解除 {{ deletion?.source }} 的封禁？</p>
  </a-modal>
</template>

<style scoped>
.rules-panel { display: grid; gap: 12px; }
.rules-toolbar { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px 16px; }
.rules-search { display: flex; flex: 1 1 225px; gap: 8px; max-inline-size: 340px; }
.rules-search :deep(.ant-input-affix-wrapper) { min-inline-size: 0; }
@media (max-width: 530px) {
  .rules-search { max-inline-size: none; flex-basis: 100%; }
}
</style>
