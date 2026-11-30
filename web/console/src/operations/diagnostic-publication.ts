import type { PortPublication } from './api'

export const publicationStatuses: Record<PortPublication, [string, string]> = {
  not_applicable: ['不适用', 'default'],
  publication_unknown: ['尚无端口发布声明', 'default'],
  host_network: ['使用宿主网络，外部可达性待验证', 'blue'],
  loopback_only: ['入口仅监听回环地址', 'orange'],
  bridge_published: ['容器端口在部署声明的发布范围内', 'blue'],
  bridge_unpublished: ['容器端口超出部署声明的发布范围', 'red'],
}
