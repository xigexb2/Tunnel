# Concepts

[Documentation](README.md) · [简体中文](../zh-cn/concepts.md)

| Concept | Meaning |
| --- | --- |
| Gateway | Runs `server`, accepts device connections, and provides service ingress and the web console. |
| Provider | Runs `client` and can reach the private service targeted by a mapping. |
| Visitor | Runs `client` and reaches an authorized private mapping through a local entry point. |
| Mapping | Defines the entry point, provider, and target. Public mappings use gateway ingress. Private mappings are available to authorized devices. |
| Project | Groups devices, mappings, and access permissions in the console. |

A client device can provide a service through one mapping and access another device's service through a different mapping. For visitor mappings, grant access per device in the mapping details. Each authorized device opens its own local listener. Devices connect using operational certificates trusted by the gateway. Clients use a device key to request an operational certificate. On a new machine, the same device key and server CA preserve the device identity.

[Setup](setup.md) · [Examples](examples.md)
