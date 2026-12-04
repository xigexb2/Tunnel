<script setup lang="ts">
import { computed } from 'vue'
import type { Client } from '../../api'
import type { VisitorSource } from './visitor-source'

const props = defineProps<{ devices: Client[]; provider: string }>()
const source = defineModel<VisitorSource>({ required: true })
const clients = computed(() => props.devices.map(device => ({
  value: device.id,
  label: device.label + (device.access.type === 'mqtt' ? '（仅 MQTT 桥接）' : device.online ? '' : '（离线）'),
  disabled: device.id === props.provider || device.access.type === 'mqtt' || !device.online,
})))
</script>

<template>
  <section aria-label="来源客户端与监听">
    <a-form-item label="来源客户端" html-for="visitor-source-client" required>
      <a-select id="visitor-source-client" v-model:value="source.device" :options="clients"
        placeholder="选择接收访问的在线客户端" show-search option-filter-prop="label" />
    </a-form-item>
    <div class="listener-fields">
      <a-form-item label="来源端监听 IP" html-for="visitor-source-host" required
        extra="本机访问用 127.0.0.1。需要从局域网访问时，填写来源客户端的内网 IP。">
        <a-input id="visitor-source-host" v-model:value="source.host" placeholder="127.0.0.1" />
      </a-form-item>
      <a-form-item label="来源端监听端口" html-for="visitor-source-port" required>
        <a-input-number id="visitor-source-port" v-model:value="source.port" :min="1" :max="65535" :precision="0" />
      </a-form-item>
    </div>
    <details class="gateway-options">
      <summary>网关连接设置</summary>
      <a-form-item label="网关业务入口" html-for="visitor-source-gateway" extra="留空使用服务端公布的业务入口。">
        <a-input id="visitor-source-gateway" v-model:value="source.gateway" placeholder="wss://gateway.example.com:9653" :maxlength="240" />
      </a-form-item>
    </details>
  </section>
</template>

<style scoped>
.listener-fields { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); gap: 0 12px; }
.listener-fields :deep(.ant-input-number) { width: 100%; }
.gateway-options { margin-bottom: 20px; }
.gateway-options summary { cursor: pointer; color: var(--console-muted); }
.gateway-options[open] summary { margin-bottom: 12px; }
@media (max-width: 480px) {
  .listener-fields { grid-template-columns: minmax(0, 1fr); }
}
</style>
