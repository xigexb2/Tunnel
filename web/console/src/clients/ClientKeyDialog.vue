<script setup lang="ts">
import type { Client } from '../api'
import { defineAsyncComponent } from 'vue'
import { useConsole } from '../store'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ClientCertificateDownload from './ClientCertificateDownload.vue'

const ClientDeployment = defineAsyncComponent(() => import('./deployment/ClientDeployment.vue'))
defineProps<{ client: Pick<Client, 'id' | 'label' | 'client_type'>; mqtt?: boolean }>()
const emit = defineEmits<{ close: [] }>()
const state = useConsole()
</script>

<template>
  <BusinessDrawer title="配置与证书" :description="client.label" :width="840" @close="emit('close')">
    <template #summary>
      <span class="client-id">客户端 ID <code>{{ client.id }}</code></span>
    </template>
    <ClientCertificateDownload v-if="mqtt" :client="client" />
    <ClientDeployment v-else :key="client.id" :client-id="client.id" :client-type="client.client_type"
      :can-manage="state.can('clients.configure')" />
  </BusinessDrawer>
</template>

<style scoped>
.client-id { overflow-wrap: anywhere; }
</style>
