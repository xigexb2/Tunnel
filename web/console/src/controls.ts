import { defineComponent, h, type App } from 'vue'
import { Alert, AutoComplete, Button, Checkbox, ConfigProvider, Descriptions, Empty,
  Form, Input, InputNumber, Menu, Modal, Pagination, Popconfirm, Radio, Select,
  Space, Spin, Statistic, Switch, Tabs, Tag } from 'ant-design-vue'

/** 构建检查与浏览器共用注册入口，避免模板中的控件被当成空标签。 */
export function installControls(app: App) {
  app.component('AModal', defineComponent({
    inheritAttrs: false,
    setup(_, { attrs, slots }) {
      return () => h(Modal, { ...attrs, 'mask-closable': false, maskClosable: false }, slots)
    },
  }))
  for (const component of [Alert, AutoComplete, Button, Checkbox, ConfigProvider, Descriptions, Empty,
    Form, Input, InputNumber, Menu, Pagination, Popconfirm, Radio, Select,
    Space, Spin, Statistic, Switch, Tabs, Tag]) {
    app.use(component)
  }
}
