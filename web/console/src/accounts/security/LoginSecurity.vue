<script setup lang="ts">
import { TabPane, Tabs } from 'ant-design-vue'
import LoginPolicy from './LoginPolicy.vue'
import LoginSecurityRecords from './LoginSecurityRecords.vue'
</script>

<template>
  <Tabs class="security-tabs" aria-label="安全管理" destroy-inactive-tab-pane>
    <TabPane key="policy" tab="登录与密码策略">
      <LoginPolicy />
    </TabPane>
    <TabPane key="attempts" tab="登录失败">
      <LoginSecurityRecords key="attempts" type="attempts" />
    </TabPane>
    <TabPane key="bans" tab="IP 封禁">
      <LoginSecurityRecords key="bans" type="bans" />
    </TabPane>
  </Tabs>
</template>

<style scoped>
@media (max-width: 600px) {
  .security-tabs :deep(.ant-tabs-tab + .ant-tabs-tab) { margin-inline-start: 16px; }
}
</style>
