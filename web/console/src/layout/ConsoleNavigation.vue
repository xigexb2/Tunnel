<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue'
import { consolePaths, type ConsolePanel } from '../useConsoleNavigation'
import ConsoleIcon from './ConsoleIcon.vue'

const props = defineProps<{ panel?: ConsolePanel; visiblePanels: ConsolePanel[]; collapsed?: boolean }>()
const emit = defineEmits<{ select: [panel: ConsolePanel]; expand: [] }>()
const groups = [
  { title: '运行状态', icon: 'activity', items: [
    ['overview', '运行概览', 'overview'], ['monitoring', '运维监控', 'activity'], ['diagnostics', '代理诊断', 'activity'], ['traffic', '历史流量', 'traffic'], ['activity', '连接活动', 'history'],
  ] },
  { title: '客户端', icon: 'devices', items: [
    ['clients', '列表', 'devices'],
    ['endpoints', 'Endpoint 节点', 'globe'],
    ['ddns', '动态 DNS', 'globe'],
  ] },
  { title: '资源', icon: 'resources', items: [
    ['mappings', '穿透映射', 'mapping'], ['public', '域名管理', 'globe'], ['dnsCredentials', 'DNS 凭据', 'lock'],
    ['certificates', 'SSL证书', 'certificate'], ['rotation', '证书轮换', 'certificate'],
    ['ports', '端口资源', 'ports'], ['mqttRelays', '中继 MQTT', 'protocols'], ['targetPresets', '常用目标', 'mapping'], ['protocols', '协议目录', 'protocols'],
  ] },
  { title: '通知', icon: 'bell', items: [
    ['notifications', '通知渠道', 'bell'], ['notificationTemplates', '通知模板', 'protocols'],
  ] },
  { title: '安全', icon: 'security', items: [
    ['security', '安全组', 'security'], ['geox', 'GeoX 数据', 'globe'], ['securityManagement', '安全管理', 'lock'],
  ] },
  { title: '系统', icon: 'system', items: [
    ['audit', '审计记录', 'audit'], ['configurationHistory', '配置记录', 'history'],
    ['jobs', '任务调度', 'calendar'], ['accounts', '账号管理', 'visitors'], ['roles', '角色权限', 'visitors'],
    ['downloadProxies', '代理配置', 'mapping'], ['compatClients', '兼容客户端', 'devices'],
    ['systemSettings', '系统设置', 'appearance'],
  ] },
] as const

const visibleGroups = computed(() => groups.map(group => ({
  ...group,
  items: group.items.filter(([panel]) => props.visiblePanels.includes(panel)),
})).filter(group => group.items.length))

const navigationId = 'console-navigation-group-' + useId()
const activeGroup = computed(() => visibleGroups.value.find(group =>
  group.items.some(([panel]) => panel === props.panel))?.title)
const openGroup = ref<string>()

watch([() => props.panel, activeGroup], () => {
  openGroup.value = activeGroup.value
}, { immediate: true })

function toggleGroup(title: string) {
  if (props.collapsed) {
    openGroup.value = title
    emit('expand')
    return
  }
  openGroup.value = openGroup.value === title ? undefined : title
}

function follow(event: MouseEvent, panel: ConsolePanel) {
  if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
  event.preventDefault()
  emit('select', panel)
}
</script>

<template>
  <nav class="console-nav" :class="{ 'nav-collapsed': collapsed }" aria-label="控制台导航">
    <section v-for="(group, index) in visibleGroups" :key="group.title" :aria-label="group.title">
      <h2>
        <button type="button" class="group-toggle" :class="{ 'contains-current': activeGroup === group.title }"
          :aria-expanded="!collapsed && openGroup === group.title" :aria-controls="navigationId + '-' + index"
          :aria-label="group.title" :title="collapsed ? group.title : undefined" @click="toggleGroup(group.title)">
          <ConsoleIcon :name="group.icon" />
          <span v-if="!collapsed">{{ group.title }}</span>
          <ConsoleIcon v-if="!collapsed" name="chevron" class="group-chevron" />
        </button>
      </h2>
      <ul v-show="!collapsed && openGroup === group.title" :id="navigationId + '-' + index">
        <li v-for="[key, label, icon] in group.items" :key="key">
          <a :href="consolePaths[key]" :aria-current="panel === key ? 'page' : undefined" @click="follow($event, key)">
            <ConsoleIcon :name="icon" />
            <span>{{ label }}</span>
          </a>
        </li>
      </ul>
    </section>
  </nav>
</template>

<style scoped>
.console-nav { display: grid; align-content: start; gap: 4px; padding: 14px 12px; }
.console-nav h2 { margin: 0; font-size: inherit; }
.group-toggle, .console-nav a {
  display: flex;
  align-items: center;
  gap: 11px;
  width: 100%;
  min-block-size: 40px;
  padding: 7px 11px;
  border: 0;
  border-radius: 9px;
  background: transparent;
  color: var(--console-muted);
  font: inherit;
  text-align: start;
  text-decoration: none;
  cursor: pointer;
}
.group-toggle { font-weight: 560; }
.group-toggle:hover, .console-nav a:hover { background: var(--console-surface-muted); color: var(--console-text); }
.group-toggle.contains-current { color: var(--console-accent-text, var(--console-link)); }
.group-toggle .console-icon { font-size: 18px; }
.group-toggle .group-chevron { margin-inline-start: auto; font-size: 14px; }
.group-toggle[aria-expanded='true'] .group-chevron { transform: rotate(90deg); }
.console-nav ul {
  display: grid;
  gap: 2px;
  margin: 3px 0 6px 19px;
  padding: 0 0 0 10px;
  border-inline-start: 1px solid var(--console-border);
  list-style: none;
}
.console-nav a { min-block-size: 37px; }
.console-nav a .console-icon { font-size: 16px; }
.console-nav a[aria-current='page'], .nav-collapsed .group-toggle.contains-current {
  background: var(--console-accent-muted, var(--console-selected));
  color: var(--console-accent-text, var(--console-link));
  font-weight: 650;
}
.nav-collapsed { padding-inline: 9px; }
.nav-collapsed .group-toggle { justify-content: center; min-block-size: 44px; padding: 0; }
.console-nav :is(a, button):focus-visible {
  outline: 2px solid var(--console-accent, var(--console-link));
  outline-offset: -2px;
}
@media (max-width: 900px) {
  .console-nav :is(a, button) { min-block-size: 44px; }
}
</style>
