<script setup lang="ts">
withDefaults(defineProps<{ idPrefix?: string }>(), { idPrefix: 'mapping-target' })
const host = defineModel<string>('host', { required: true })
const port = defineModel<number | undefined>('port')
</script>

<template>
  <div class="target-address">
    <a-form-item label="目的地址"  :html-for="idPrefix + '-host'" required>
      <a-input :id="idPrefix + '-host'" v-model:value="host" autocomplete="off" placeholder="内网域名、IPv4 或 IPv6" />
    </a-form-item>
    <a-form-item label="目的端口"  :html-for="idPrefix + '-port'" required>
      <a-input-number :id="idPrefix + '-port'" v-model:value="port" :min="1" :max="65535" :precision="0" placeholder="例如 8080" />
    </a-form-item>
  </div>
</template>

<style scoped>
.target-address { display: grid; grid-template-columns: minmax(0, 2fr) minmax(128px, 1fr); gap: 12px; }
.target-address :deep(.ant-input-number) { width: 100%; }
@media (max-width: 480px) {
  .target-address { grid-template-columns: minmax(0, 1fr); gap: 0; }
}
</style>
