import vue from '@vitejs/plugin-vue'
import {defineConfig} from 'vite'

export default defineConfig({
    plugins: [vue()],
    server: {host: '127.0.0.1', proxy: {'/api': 'http://127.0.0.1:8443'}},
    build: {
        rollupOptions: {
            output: {
                onlyExplicitManualChunks: true,
                // 将体积较大的第三方依赖拆成稳定的缓存块，避免首屏入口包超过 500KB。
                manualChunks(id) {
                    if (!id.includes('node_modules')) return undefined
                    // Ant Design Vue 组件之间存在交叉引用，拆分组件会生成循环 chunk。
                    // 合并为单一 chunk，确保生产环境按固定顺序完成模块初始化。
                    if (id.includes('/ant-design-vue/') || id.includes('/@ant-design/')) return 'vendor-ant'
                    const componentChunk = (marker: string, prefix: string, split: ReadonlySet<string>) => {
                        const relative = id.split(marker)[1]
                        const component = relative?.split('/')[0]
                        return component && split.has(component) ? `${prefix}-${component}` : prefix
                    }
                    if (id.includes('/vxe-table/es/')) return componentChunk('/vxe-table/es/', 'vendor-vxe', new Set(['grid', 'locale', 'table', 'toolbar', 'ui']))
                    if (id.includes('/@vxe-ui/core/es/')) return componentChunk('/@vxe-ui/core/es/', 'vendor-vxe-core', new Set(['src']))
                    if (id.includes('/xe-utils/')) return 'vendor-vxe-utils'
                    if (id.includes('/markdown-it/') || id.includes('/yaml/')) return 'vendor-content'
                    if (id.includes('/@noble/')) return 'vendor-crypto'
                    if (id.includes('/vue/') || id.includes('/pinia/')) return 'vendor-vue'
                    return 'vendor'
                },
            },
        },
    },
})
