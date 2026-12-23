<script setup lang="ts">
import { ref } from 'vue'
import { TabPane, Tabs } from 'ant-design-vue'
import LoginPolicy from './LoginPolicy.vue'
import LoginSecurityRecords from './LoginSecurityRecords.vue'
import LoginBanRules from './LoginBanRules.vue'
import WafCatalog from './WafCatalog.vue'

const banTab = ref('records')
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
      <Tabs v-model:active-key="banTab" size="small" aria-label="IP 封禁" destroy-inactive-tab-pane>
        <TabPane key="records" tab="IP 封禁记录">
          <LoginSecurityRecords key="bans" type="bans" @rule-saved="banTab = 'rules'" />
        </TabPane>
        <TabPane key="rules" tab="封禁规则">
          <LoginBanRules />
        </TabPane>
      </Tabs>
    </TabPane>
    <TabPane key="waf" tab="WAF 规则库">
      <WafCatalog />
    </TabPane>
  </Tabs>
</template>

<style scoped>
@media (max-width: 600px) {
  .security-tabs :deep(.ant-tabs-tab + .ant-tabs-tab) { margin-inline-start: 16px; }
}
</style>
