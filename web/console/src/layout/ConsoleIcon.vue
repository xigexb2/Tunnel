<script setup lang="ts">
const shapes = {
  overview: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  activity: 'M3 12h4l3-8 4 16 3-8h4',
  devices: 'M3 4h18v12H3z M8 20h8 M12 16v4',
  visitors: 'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2 M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8 M22 21v-2a4 4 0 0 0-3-4 M17 3a4 4 0 0 1 0 8',
  system: 'M4 5h16 M4 12h16 M4 19h16 M8 3v4 M16 10v4 M10 17v4',
  appearance: 'M4 4h16v16H4z M4 9h16 M9 9v11 M7 6.5h.01 M10 6.5h.01',
  bell: 'M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9 M10 21h4',
  resources: 'M12 3 2 8l10 5 10-5-10-5z M2 12l10 5 10-5 M2 16l10 5 10-5',
  security: 'M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11z M9 12l2 2 4-4',
  traffic: 'M3 3v18h18 M6 15l5-5 4 3 6-6',
  audit: 'M7 3h10v4H7z M17 5h3v17H4V5h3 M8 12h8 M8 16h6',
  history: 'M3 12a9 9 0 1 0 2.6-6.4L3 8 M3 3v5h5 M12 7v5l3 2',
  calendar: 'M3 5h18v16H3z M3 9h18 M7 3v4 M17 3v4 M8 14h2 M14 14h2',
  account: 'M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2 M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8',
  mapping: 'M10 13a4 4 0 0 0 6 0l4-4a4 4 0 0 0-6-6l-2 2 M14 11a4 4 0 0 0-6 0l-4 4a4 4 0 0 0 6 6l2-2',
  globe: 'M22 12a10 10 0 1 0-20 0 10 10 0 0 0 20 0z M2 12h20 M12 2a15 15 0 0 1 0 20 15 15 0 0 1 0-20z',
  certificate: 'M5 14V3h14v11 M9 7h6 M9 10h6 M16 16a4 4 0 1 0-8 0 4 4 0 0 0 8 0z M10 20v2l2-1 2 1v-2',
  ports: 'M3 5h18v6H3z M3 13h18v6H3z M7 8h.01 M7 16h.01 M12 8h5 M12 16h5',
  protocols: 'M4 19.5V5a2 2 0 0 1 2-2h14v18H6a2 2 0 0 1 0-4h14 M9 7h7 M9 11h5',
  lock: 'M5 10h14v11H5z M8 10V7a4 4 0 1 1 8 0v3 M12 14v3',
  moon: 'M20.9 13.35A9 9 0 0 1 10.65 3.1 9 9 0 1 0 20.9 13.35z',
  sun: 'M16 12a4 4 0 1 0-8 0 4 4 0 0 0 8 0z M12 2v2 M12 20v2 M2 12h2 M20 12h2 M5 5l1.5 1.5 M17.5 17.5 19 19 M5 19l1.5-1.5 M17.5 6.5 19 5',
  collapse: 'M11 5l-7 7 7 7 M19 5l-7 7 7 7',
  expand: 'M5 5l7 7-7 7 M13 5l7 7-7 7',
  chevron: 'M9 5l7 7-7 7',
  menu: 'M4 6h16 M4 12h16 M4 18h16',
  close: 'M6 6l12 12 M18 6 6 18',
  logout: 'M11 4H4v16h7 M9 12h12 M17 8l4 4-4 4',
  up: 'M12 19V5m-6 6 6-6 6 6',
  down: 'M12 5v14m-6-6 6 6 6-6',
  offline: 'M3 4h18v12H3z M8 20h8 M12 16v4 M10 8l4 4m0-4-4 4',
  alert: 'M10.4 4.5 3.2 18a1.4 1.4 0 0 0 1.2 2h15.2a1.4 1.4 0 0 0 1.2-2L13.6 4.5a1.8 1.8 0 0 0-3.2 0z M12 9v4m0 3.5h.01',
  clock: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z M12 6v6l4 2',
  package: 'M4 7l8-4 8 4v10l-8 4-8-4z M4 7l8 4 8-4m-8 4v10',
  sync: 'M20 7v5h-5m-11 5v-5h5m-4 0a7 7 0 0 1 12-5l3 3M4 14l3 3a7 7 0 0 0 12-5',
} as const

defineProps<{ name: keyof typeof shapes }>()
</script>

<template>
  <svg class="console-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65"
    stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
    <path :d="shapes[name]" />
  </svg>
</template>

<style scoped>
.console-icon { flex: none; width: 1em; height: 1em; }
</style>
