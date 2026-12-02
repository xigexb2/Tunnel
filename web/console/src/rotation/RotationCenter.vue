<script setup lang="ts">
import { ref } from 'vue'
import { TabPane, Tabs } from 'ant-design-vue'
import type { Client } from '../api'
import DeviceRotation from './DeviceRotation.vue'
import GatewayRotation from './GatewayRotation.vue'
import PublicCertificatePanel from './PublicCertificatePanel.vue'

defineProps<{ devices: Client[]; initialDevice?: string; canConfigure: boolean; canViewGateway: boolean }>()
const tab = ref('device')
</script>

<template>
  <section aria-label="证书与凭据轮换">
    <Tabs v-if="canViewGateway" v-model:active-key="tab" destroy-inactive-tab-pane>
      <TabPane key="device" tab="客户端证书">
        <DeviceRotation :devices="devices" :initial-device="initialDevice" :can-configure="canConfigure" />
      </TabPane>
      <TabPane key="gateway" tab="网关与凭据">
        <GatewayRotation :can-manage="canConfigure" />
      </TabPane>
      <TabPane key="public" tab="公网业务证书">
        <PublicCertificatePanel :can-manage="canConfigure" />
      </TabPane>
    </Tabs>
    <DeviceRotation v-else :devices="devices" :initial-device="initialDevice" :can-configure="canConfigure" />
  </section>
</template>
