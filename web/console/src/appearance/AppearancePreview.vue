<script setup lang="ts">
defineProps<{
  siteName: string
  version: string
  logos: readonly [string, string]
  favicons: readonly [string, string]
}>()

const themes = ['浅色', '深色'] as const
</script>

<template>
  <aside class="appearance-preview" aria-labelledby="appearance-preview-title">
    <h3 id="appearance-preview-title">外观预览</h3>
    <div class="preview-themes">
      <figure v-for="(theme, index) in themes" :key="theme" class="preview-figure">
        <figcaption>{{ theme }}</figcaption>
        <div class="preview-window" :class="{ 'preview-window--dark': index === 1 }">
          <div class="preview-tab">
            <img :src="favicons[index]" alt="" width="16" height="16">
            <span :title="siteName">{{ siteName }}</span>
          </div>
          <div class="preview-brand">
            <img :src="logos[index]" alt="" width="36" height="36">
            <div class="preview-names">
              <strong :title="siteName">{{ siteName }}</strong>
              <span>{{ version }}</span>
            </div>
          </div>
        </div>
      </figure>
    </div>
  </aside>
</template>

<style scoped>
.appearance-preview,
.preview-themes {
  display: grid;
  gap: 14px;
  min-inline-size: 0;
}
.appearance-preview h3 {
  margin: 0;
  color: var(--console-text);
  font-size: 16px;
  font-weight: 680;
}
.preview-figure {
  min-inline-size: 0;
  margin: 0;
}
.preview-figure figcaption {
  margin-block-end: 6px;
  color: var(--console-muted);
  font-size: 12px;
}
.preview-window {
  --preview-surface: #fff;
  --preview-outer: #f4f6f8;
  --preview-edge: #e1e7ed;
  --preview-text: #192735;
  --preview-muted: #506273;
  overflow: hidden;
  border: 1px solid var(--preview-edge);
  border-radius: 10px;
  background: var(--preview-outer);
  color: var(--preview-text);
}
.preview-window--dark {
  --preview-surface: #151f29;
  --preview-outer: #111922;
  --preview-edge: #30404f;
  --preview-text: #e8eff5;
  --preview-muted: #b1c0cd;
}
.preview-tab,
.preview-brand {
  display: flex;
  align-items: center;
  gap: 8px;
  background: var(--preview-surface);
}
.preview-tab {
  max-inline-size: 174px;
  margin: 6px 8px 0;
  padding: 5px 8px;
  border: 1px solid var(--preview-edge);
  border-block-end: 0;
  border-radius: 6px 6px 0 0;
  font-size: 11px;
}
.preview-brand {
  gap: 11px;
  padding: 13px;
  border-block-start: 1px solid var(--preview-edge);
}
.preview-window img {
  flex: 0 0 auto;
  object-fit: contain;
}
.preview-names {
  display: grid;
  min-inline-size: 0;
  max-inline-size: 203px;
  gap: 2px;
}
.preview-names strong,
.preview-tab span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.preview-names strong {
  font-size: 16px;
  font-weight: 700;
  line-height: 1.24;
}
.preview-names span {
  color: var(--preview-muted);
  font-size: 12px;
  line-height: 1.2;
}
@media (min-width: 670px) and (max-width: 1039px) {
  .preview-themes { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
</style>
