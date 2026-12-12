<!--
  编辑将要写入 frpc 配置的 TCP 和 UDP 代理。
  author: xigexb
  data: 2026-12-12T13:33:24+08:00
  since: 0.0.2
-->
<!--
  编辑写入 frpc.toml 的 TCP 和 UDP 代理条目。
  创建时间：2026-12-12T13:33:24+08:00
  版本：0.0.2
  作者：xigexb
-->
<script setup lang="ts">
import { useId } from 'vue'
import type { DeploymentProxy } from './api'

const proxies = defineModel<DeploymentProxy[]>({ required: true })
const id = useId()
const protocols = [{ label: 'TCP', value: 'tcp' }, { label: 'UDP', value: 'udp' }]

/** 为新条目选择未使用的代理名，业务端口由用户指定。 */
function add() {
  let number = proxies.value.length + 1
  while (proxies.value.some(proxy => proxy.name === 'proxy-' + number)) number++
  proxies.value = [...proxies.value, {
    name: 'proxy-' + number, type: 'tcp', local_host: '127.0.0.1', local_port: null, remote_port: null,
  }]
}
</script>

<template>
  <section aria-label="FRP 业务代理">
    <div class="heading"><h3>业务代理</h3><a-button size="small" @click="add">添加代理</a-button></div>
    <div v-for="(proxy, index) in proxies" :key="index" class="proxy-row">
      <a-form-item label="代理名称" :html-for="id + '-name-' + index">
        <a-input :id="id + '-name-' + index" v-model:value="proxy.name" maxlength="128" />
      </a-form-item>
      <a-form-item label="协议" :html-for="id + '-type-' + index">
        <a-select :id="id + '-type-' + index" v-model:value="proxy.type" :options="protocols" />
      </a-form-item>
      <a-form-item label="目标主机" :html-for="id + '-host-' + index">
        <a-input :id="id + '-host-' + index" v-model:value="proxy.local_host" maxlength="253" />
      </a-form-item>
      <a-form-item label="目标端口" :html-for="id + '-local-' + index">
        <a-input-number :id="id + '-local-' + index" v-model:value="proxy.local_port" :min="1" :max="65535" :precision="0" />
      </a-form-item>
      <a-form-item label="对外端口" :html-for="id + '-remote-' + index">
        <a-input-number :id="id + '-remote-' + index" v-model:value="proxy.remote_port" :min="0" :max="65535" :precision="0" />
      </a-form-item>
      <a-button type="link" danger :aria-label="'移除代理 ' + (proxy.name || index + 1)"
        @click="proxies = proxies.filter((_, i) => i !== index)">移除</a-button>
    </div>
  </section>
</template>

<style scoped>
.heading { display: flex; align-items: center; justify-content: space-between; margin-block: 4px 12px; }
.heading h3 { margin: 0; font-size: 1rem; }
.proxy-row { display: grid; grid-template-columns: 1.2fr .8fr 1.2fr 1fr 1fr auto; gap: 8px; align-items: end; margin-block-end: 12px; }
.proxy-row :deep(.ant-form-item) { min-width: 0; margin: 0; }
.proxy-row :deep(.ant-input-number) { width: 100%; }
@media (max-width: 820px) { .proxy-row { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
@media (max-width: 480px) { .proxy-row { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
</style>
