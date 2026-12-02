<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue'
import { Dropdown, Menu, MenuItem } from 'ant-design-vue'
import BrandLogo from '../brand/BrandLogo.vue'
import type { ConsolePanel } from '../useConsoleNavigation'
import ConsoleNavigation from './ConsoleNavigation.vue'

const props = defineProps<{ panel?: ConsolePanel; username?: string; visiblePanels: ConsolePanel[] }>()
const emit = defineEmits<{ select: [panel: ConsolePanel]; password: []; logout: [] }>()
const drawer = ref<HTMLDialogElement>()
const navigationOpen = ref(false)
const accountOpen = ref(false)
const compact = window.matchMedia('(max-width: 900px)')

function openNavigation() {
  if (!drawer.value || drawer.value.open) return
  accountOpen.value = false
  drawer.value.showModal()
  navigationOpen.value = true
}

function closeNavigation() {
  drawer.value?.close()
  navigationOpen.value = false
}

function switchLayout(event: MediaQueryListEvent) {
  if (!event.matches) closeNavigation()
}

function select(panel: ConsolePanel) {
  closeNavigation()
  if (panel !== props.panel) window.scrollTo({ top: 0 })
  emit('select', panel)
}

function accountAction(key: string | number) {
  accountOpen.value = false
  if (key === 'password') emit('password')
  if (key === 'logout') emit('logout')
}

watch(() => props.panel, closeNavigation)
onMounted(() => compact.addEventListener('change', switchLayout))
onUnmounted(() => compact.removeEventListener('change', switchLayout))
</script>

<template>
  <div class="shell">
    <aside class="console-sidebar">
      <div class="sidebar-brand"><BrandLogo /></div>
      <ConsoleNavigation :panel="panel" :visible-panels="visiblePanels" @select="select" />
    </aside>

    <main class="workspace">
      <header class="topbar">
        <div class="mobile-brand">
          <button v-if="visiblePanels.length" type="button" class="shell-icon-button" aria-label="打开控制台导航" aria-controls="console-drawer"
            aria-haspopup="dialog" :aria-expanded="navigationOpen" @click="openNavigation">
            <span class="menu-icon" aria-hidden="true"></span>
          </button>
          <BrandLogo />
        </div>
        <div class="topbar-project"><slot name="project" /></div>
        <Dropdown v-model:open="accountOpen" placement="bottomRight" :trigger="['click']" autofocus>
          <button type="button" class="account-trigger" :aria-label="username ? `账号操作：${username}` : '账号操作'"
            aria-haspopup="menu" :aria-expanded="accountOpen" @keydown.down.prevent="accountOpen = true">
            <span class="account-avatar" aria-hidden="true">{{ username?.slice(0, 1).toUpperCase() }}</span>
            <span class="account-name">{{ username }}</span>
            <span class="account-chevron" aria-hidden="true"></span>
          </button>
          <template #overlay>
            <Menu @click="event => accountAction(event.key)">
              <MenuItem key="password">修改密码</MenuItem>
              <MenuItem key="logout" danger>退出</MenuItem>
            </Menu>
          </template>
        </Dropdown>
      </header>
      <slot />
    </main>

    <dialog id="console-drawer" ref="drawer" class="console-drawer" aria-label="控制台导航"
      @close="navigationOpen = false" @click.self="closeNavigation">
      <div class="drawer-layout">
        <div class="drawer-heading">
          <BrandLogo />
          <button type="button" class="shell-icon-button" aria-label="关闭控制台导航" autofocus @click="closeNavigation">
            <span class="close-icon" aria-hidden="true"></span>
          </button>
        </div>
        <ConsoleNavigation :panel="panel" :visible-panels="visiblePanels" @select="select" />
      </div>
    </dialog>
  </div>
</template>

<style scoped>
.shell {
  display: grid;
  grid-template-columns: 220px minmax(0, 1fr);
  min-height: 100dvh;
}
.workspace { min-width: 0; }
.console-sidebar {
  position: sticky;
  inset-block-start: 0;
  display: flex;
  flex-direction: column;
  height: 100dvh;
  border-inline-end: 1px solid var(--console-border);
  background: var(--console-surface);
}
.console-sidebar > nav, .drawer-layout > nav {
  min-height: 0;
  overflow-y: auto;
  overscroll-behavior: contain;
}
.sidebar-brand {
  --console-logo-width: 166px;
  display: flex;
  align-items: center;
  min-height: 64px;
  padding-inline: 18px;
  border-bottom: 1px solid var(--console-border);
}
.topbar {
  position: sticky;
  inset-block-start: 0;
  z-index: 12;
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: center;
  gap: 12px;
  min-height: 64px;
  padding: 6px clamp(16px, 2.2vw, 32px);
  border-bottom: 1px solid var(--console-border);
  background: var(--console-surface);
}
.topbar-project { min-width: 0; }
.mobile-brand { display: none; }
.shell-icon-button, .account-trigger {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 44px;
  min-height: 44px;
  padding: 0;
  border: 0;
  border-radius: 8px;
  background: transparent;
  color: var(--console-text);
  cursor: pointer;
}
.shell-icon-button:hover, .account-trigger:hover { background: var(--console-surface-muted); }
.shell-icon-button:focus-visible, .account-trigger:focus-visible { outline: 2px solid var(--console-link); }
.menu-icon {
  width: 18px;
  height: 2px;
  border-radius: 1px;
  background: currentColor;
  box-shadow: 0 -5px currentColor, 0 5px currentColor;
}
.close-icon { position: relative; width: 18px; height: 18px; }
.close-icon::before, .close-icon::after {
  position: absolute;
  inset: 8px 0 auto;
  height: 2px;
  border-radius: 1px;
  background: currentColor;
  transform: rotate(45deg);
  content: '';
}
.close-icon::after { transform: rotate(-45deg); }
.account-trigger { gap: 8px; padding-inline: 7px; }
.account-avatar {
  display: grid;
  flex: 0 0 27px;
  height: 27px;
  place-items: center;
  border-radius: 50%;
  background: var(--console-selected);
  font-size: 12px;
  font-weight: 650;
}
.account-name { max-width: 15ch; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.account-chevron {
  flex: 0 0 6px;
  height: 6px;
  margin: -3px 2px 0 1px;
  border: solid currentColor;
  border-width: 0 1px 1px 0;
  transform: rotate(45deg);
}
.console-drawer {
  inset: 0 auto 0 0;
  width: min(300px, calc(100% - 44px));
  max-width: none;
  height: 100dvh;
  max-height: none;
  margin: 0;
  padding: 0;
  overflow: hidden;
  border: 0;
  border-inline-end: 1px solid var(--console-border);
  background: var(--console-surface);
  color: var(--console-text);
}
.console-drawer::backdrop { background: rgb(12 26 39 / 54%); }
.drawer-layout { display: flex; flex-direction: column; height: 100%; }
.drawer-heading {
  --console-logo-width: 160px;
  display: flex;
  flex: 0 0 auto;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: max(6px, env(safe-area-inset-top)) 12px 6px;
  border-bottom: 1px solid var(--console-border);
}
.drawer-layout > nav { padding-bottom: max(12px, env(safe-area-inset-bottom)); }
:global(html:has(.console-drawer[open])) { overflow: hidden; }

@media (max-width: 900px) {
  .shell { grid-template-columns: minmax(0, 1fr); }
  .console-sidebar { display: none; }
  .topbar {
    grid-template-columns: minmax(0, 1fr) auto auto;
    gap: 4px 8px;
    min-height: 56px;
    padding: 4px max(12px, env(safe-area-inset-right)) 4px max(12px, env(safe-area-inset-left));
  }
  .mobile-brand {
    --console-logo-width: 134px;
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }
  .mobile-brand .shell-icon-button { flex: 0 0 44px; }
  .mobile-brand :deep(.brand-logo) { min-width: 0; }
}

@media (max-width: 580px) {
  .topbar { grid-template-columns: minmax(0, 1fr) auto; }
  .topbar-project {
    grid-row: 2;
    grid-column: 1 / -1;
    padding-block: 3px 2px;
    border-top: 1px solid var(--console-border);
  }
  .account-name { max-width: 10ch; }
}

@media (max-width: 360px) {
  .account-name { display: none; }
}
</style>
