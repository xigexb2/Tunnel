<script setup lang="ts">
import { computed } from 'vue'
import { consolePaths, type ConsolePanel } from '../useConsoleNavigation'

const props = defineProps<{ panel?: ConsolePanel; visiblePanels: ConsolePanel[] }>()
const emit = defineEmits<{ select: [panel: ConsolePanel] }>()

const groups: readonly { title: string; items: readonly (readonly [ConsolePanel, string])[] }[] = [
  { title: '运行状态', items: [
    ['overview', '运行概览'], ['diagnostics', '代理诊断'], ['traffic', '历史流量'],
  ] },
  { title: '客户端', items: [
    ['devices', '设备管理'], ['visitors', '访问者'],
  ] },
  { title: '系统', items: [
    ['audit', '审计记录'], ['configurationHistory', '配置履历'],
    ['jobs', '任务调度'], ['accounts', '账号与权限'],
  ] },
  { title: '通知', items: [['notifications', '告警与通知']] },
  { title: '资源', items: [
    ['mappings', '穿透映射'], ['public', '公网域名与路由'], ['rotation', '证书轮换'], ['ports', '端口资源'],
    ['protocols', '协议目录'],
  ] },
  { title: '安全', items: [
    ['security', '安全组'], ['securityManagement', '安全管理'],
  ] },
]

const visibleGroups = computed(() => groups.map(group => ({
  title: group.title,
  items: group.items.filter(([panel]) => props.visiblePanels.includes(panel)),
})).filter(group => group.items.length))

function follow(event: MouseEvent, panel: ConsolePanel) {
  if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
  event.preventDefault()
  emit('select', panel)
}
</script>

<template>
  <nav class="console-nav" aria-label="控制台导航">
    <section v-for="group in visibleGroups" :key="group.title" :aria-label="group.title">
      <h2>{{ group.title }}</h2>
      <ul>
        <li v-for="[key, label] in group.items" :key="key">
          <a :href="consolePaths[key]" :aria-current="panel === key ? 'page' : undefined" @click="follow($event, key)">{{ label }}</a>
        </li>
      </ul>
    </section>
  </nav>
</template>

<style scoped>
.console-nav { display: grid; align-content: start; gap: 14px; padding: 12px 10px; }
.console-nav h2 {
  margin: 0 0 4px;
  padding-inline: 12px;
  color: var(--console-muted);
  font-size: 12px;
  font-weight: 600;
}
.console-nav ul { display: grid; gap: 2px; margin: 0; padding: 0; list-style: none; }
.console-nav a {
  display: flex;
  align-items: center;
  min-block-size: 35px;
  padding: 6px 12px;
  border-radius: 7px;
  color: var(--console-text);
  text-decoration: none;
}
.console-nav a:hover { background: var(--console-surface-muted); }
.console-nav a[aria-current='page'] {
  background: var(--console-selected);
  box-shadow: inset 3px 0 var(--console-link);
  font-weight: 650;
}
.console-nav a:focus-visible { outline: 2px solid var(--console-link); outline-offset: -2px; }
@media (max-width: 900px) {
  .console-nav a { min-block-size: 44px; }
}
</style>
