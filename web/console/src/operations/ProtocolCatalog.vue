<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { protocolCatalog, type ProtocolEntry } from './protocol-api'

const entries = ref<ProtocolEntry[]>()
const busy = ref(false)
const error = ref('')

async function refresh() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    entries.value = await protocolCatalog()
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '读取协议目录失败'
  } finally {
    busy.value = false
  }
}

onMounted(refresh)
</script>

<template>
  <section class="table-panel" :aria-busy="busy">
    <div class="catalog-toolbar">
      <p>查看本服务端支持的业务和已配置入口。单条映射的监听与连接状态可在代理诊断中查看。</p>
      <a-button :loading="busy" @click="refresh">刷新</a-button>
    </div>
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <a-spin v-if="busy && !entries" aria-label="加载协议目录" />
    <vxe-table v-else-if="entries" :data="entries" stripe :row-config="{ keyField: 'id' }" empty-text="暂无协议">
      <vxe-column field="name" title="协议" width="108" />
      <vxe-column title="入口状态" min-width="235">
        <template #default="{ row }">
          <div class="catalog-ingresses">
            <a-tag v-for="entry in row.ingresses" :key="entry.name" :color="entry.enabled ? 'green' : undefined">
              {{ entry.name }} · {{ entry.enabled ? '已配置' : '未配置' }}
            </a-tag>
          </div>
        </template>
      </vxe-column>
      <vxe-column field="description" title="适用场景" min-width="240" />
    </vxe-table>
  </section>
</template>

<style scoped>
.catalog-toolbar { display: flex; align-items: baseline; justify-content: space-between; gap: 16px; margin-bottom: 12px; }
.catalog-toolbar p { margin: 0; color: #526176; }
.catalog-ingresses { display: flex; flex-wrap: wrap; gap: 6px; padding-block: 4px; }
.catalog-ingresses .ant-tag { margin: 0; }
.ant-alert { margin-bottom: 12px; }
</style>
