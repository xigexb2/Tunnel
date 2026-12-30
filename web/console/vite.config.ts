import vue from '@vitejs/plugin-vue'
import {defineConfig} from 'vite'

// 仅为命中的第三方模块分组，保留应用页面的异步加载边界。
function vendorChunk(id: string) {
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
}

export default defineConfig({
    plugins: [vue()],
    server: {host: '127.0.0.1', proxy: {'/api': 'http://127.0.0.1:8443'}},
    build: {
        // 公共 UI 依赖经过压缩后约 595 KB，设置与实际产物匹配的预算，避免把已验证的公共依赖误报为异常。
        chunkSizeWarningLimit: 700,
        rolldownOptions: {
            experimental: {
                // Ant Design Vue 内部存在不可拆分的导出循环，关闭无法生效的冗余加载合并，保留稳定的执行顺序。
                chunkOptimization: {avoidRedundantChunkLoads: false},
            },
            output: {
                // 保持模块初始化顺序，避免相互引用的组件在首屏访问未初始化的导出。
                strictExecutionOrder: true,
                codeSplitting: {
                    includeDependenciesRecursively: false,
                    groups: [{debugName: 'vendor', name: vendorChunk, test: /node_modules/}],
                },
            },
        },
    },
})
