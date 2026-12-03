# Concepts

[Documentation](README.md) · [简体中文](../zh-cn/concepts.md)

| Concept | Meaning |
| --- | --- |
| Gateway | Runs `server`, accepts device connections, and provides service ingress and the web console. |
| Client | A device added in the console and running `client`. |
| Provider | The client that connects to the private target for a mapping. |
| Visitor | A client authorized to use a private mapping through its own local listener. |
| Mapping | Defines the entry point, provider, and private target. Native mappings use gateway TCP or UDP ports. Routed mappings use domains and paths. Visitor mappings open local listeners on authorized clients. |
| Project | Groups devices, mappings, and access permissions in the console. |

A client can provide a service through one mapping and access another device's service through a different mapping. For visitor mappings, grant access per device under **Details → Access Authorization**. The server issues a certificate for each new client. Extract the downloaded certificate ZIP and use its PEM files with the client key shown in the console. Keep the local identity directory, key, and connection settings when moving a client.

[Setup](setup.md) · [Examples](examples.md)
