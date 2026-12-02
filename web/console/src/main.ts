import { createApp, defineComponent, h } from 'vue'
import { createPinia } from 'pinia'
import { Alert, Button, ConfigProvider, Descriptions, Form, Input, InputNumber, Menu, Modal, Select, Space, Spin, Statistic, Tag } from 'ant-design-vue'
import VxeTable from 'vxe-table'
import 'ant-design-vue/dist/reset.css'
import 'vxe-table/lib/style.css'
import App from './App.vue'
import BusinessTable from './lists/BusinessTable.vue'
import './style.css'

const app = createApp(App).use(createPinia()).use(VxeTable)
app.component('BusinessTable', BusinessTable)
app.component('AModal', defineComponent({
  inheritAttrs: false,
  setup(_, { attrs, slots }) {
    return () => h(Modal, { ...attrs, 'mask-closable': false, maskClosable: false }, slots)
  },
}))
for (const component of [Alert, Button, ConfigProvider, Descriptions, Form, Input, InputNumber, Menu, Select, Space, Spin, Statistic, Tag]) {
  app.use(component)
}
app.mount('#app')
