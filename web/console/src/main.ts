import { createApp } from 'vue'
import { createPinia } from 'pinia'
import { installControls } from './controls'
import VxeTable from 'vxe-table'
import 'ant-design-vue/dist/reset.css'
import 'vxe-table/lib/style.css'
import App from './App.vue'
import BusinessTable from './lists/BusinessTable.vue'
import './style.css'

const app = createApp(App).use(createPinia()).use(VxeTable)
app.component('BusinessTable', BusinessTable)
installControls(app)
app.mount('#app')
