# Concepts

[Documentation](README.md) · [简体中文](../zh-cn/concepts.md)

| Concept | Meaning |
| --- | --- |
| Gateway | Runs `server`, accepts device connections, and provides service ingress and the web console. |
| Client | A device running `client` and enrolled in the console. All clients use the same enrollment process. |
| Provider | The client that connects to the private target for a mapping. |
| Visitor | A client authorized to use a private mapping through its own local listener. |
| Mapping | Defines the entry point, provider, and private target. Native mappings use gateway TCP or UDP ports. Routed mappings use domains and paths. Visitor mappings open local listeners on authorized clients. |
| Project | Groups devices, mappings, and access permissions in the console. |

A client can provide a service through one mapping and access another device's service through a different mapping. For visitor mappings, grant access per device under **Details → Access Authorization**. A client uses its enrollment key to request a certificate trusted by the gateway. Use the same enrollment key and public root CA when moving a client to a new machine to preserve its device identity.

[Setup](setup.md) · [Examples](examples.md)
