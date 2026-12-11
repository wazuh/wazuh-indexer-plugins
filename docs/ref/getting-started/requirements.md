## Requirements

### Supported operating systems

The Wazuh indexer runs on 64-bit Linux, on x86_64 (AMD64) or aarch64 (ARM64) processors. See [Compatibility](../compatibility.md#supported-operating-systems) for the supported distributions and versions.

### Hardware recommendations

The Wazuh indexer can be installed as a single-node or as a multi-node cluster.

#### Hardware recommendations for each node

<table><thead>
  <tr>
    <th></th>
    <th colspan="2">Minimum</th>
    <th colspan="2">Recommended</th>
  </tr>
  <tr>
    <td>Component</td>
    <td>RAM (GB)</td>
    <td>CPU (cores)</td>
    <td>RAM (GB)</td>
    <td>CPU (cores)</td>
  </tr></thead>
  <tbody>
  <tr>
    <td>Wazuh indexer</td>
    <td>8</td>
    <td>4</td>
    <td>16</td>
    <td>8</td>
  </tr>
</tbody>
</table>

The CPU a node needs depends on the events per second (EPS) it receives and on how many of them match a detection rule. See [Performance](../performance.md) to size the nodes for your load.

#### Disk space requirements

The disk a Wazuh indexer needs depends on the findings its agents raise and on a fixed share per category, because the [retention policies](../modules/setup/retention.md) keep findings for 90 days and events only for an hour after their index rolls over. The Wazuh indexer stores four kinds of data:

| Data | Disk space | How long it is kept |
|---|---|---|
| Findings, in the `wazuh-findings-v5-*` data streams | About 0.5 KB per finding | Until the write index of its category reaches 20 GB, then 90 days after that rollover |
| Events, in the `wazuh-events-v5-*` data streams | About 0.6 KB per event | Until the write index of its category reaches 20 GB, then 1 hour after that rollover |
| Agent state and inventory: packages, processes, ports, vulnerabilities, FIM, SCA | A few MB per agent | Updated as the agent reports changes |
| Wazuh CTI content: vulnerability feed, enrichments, rules and decoders | About 0.6 GB, twice that while a content update rebuilds it | Updated by each content update |

Each events and findings category is a data stream of its own, and only its rolled-over indices are deleted. Each busy category therefore takes a share of the disk that does not depend on the number of agents: up to 20 GB of events and a findings write index of up to 20 GB, 40 GB in all. Endpoint logs (Linux, Windows, FIM, authentication) all go to the `system-activity` category, and the agents' SCA, rootcheck and vulnerability detection results go to `security`. Network devices and cloud services fill categories of their own.

On a small deployment, nothing is deleted until a write index reaches 20 GB, which can take months, so data is kept longer than the deletion age of its policy. See [Retention](../modules/setup/retention.md#low-volume-deployments-retain-data-indefinitely).

This table estimates the findings each agent adds for 90 days, depending on the type of monitored endpoint:

| Monitored endpoints | Findings per second | Findings for 90 days (GB) |
|---|---|---|
| Workstations | 0.1 | 0.4 |
| Servers | 0.25 | 1 |
| Network devices | 0.5 | 2 |

The data the Wazuh indexer keeps is the findings for 90 days of all agents, plus 40 GB per busy category, plus about 1 GB for the CTI content and the agent state. For servers on a single node, with one busy category:

| Agents | Findings for 90 days | Wazuh indexer data |
|---|---|---|
| 25 | 24 GB | 65 GB |
| 50 | 49 GB | 90 GB |
| 100 | 97 GB | 138 GB |

For example, an environment with 80 workstations, 10 servers and 10 network devices has two busy categories, one for the endpoints and one for the network devices. It keeps 60 GB of findings plus 81 GB, 141 GB in all.

Size the disk at 1.5 times the Wazuh indexer data, plus the space for the operating system and the packages. Segment merges temporarily take up to 30% more space, and the Wazuh indexer blocks writes to its indices when the disk reaches 95% usage.

The estimates assume:

- The findings rate of each type of endpoint in the first table. It depends on the log sources and on the rules, and is the figure to check first on a running deployment.
- Raw event indexing turned off, which is the default. Turning it on adds up to another 20 GB.
- A single node. On a cluster of two or more nodes, every index has a replica, and the cluster needs twice the disk space.

To measure the actual size of each kind of data on a running deployment, compare the document count and the store size of its indices:

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD \
  'https://localhost:9200/_cat/indices/wazuh-*,.ds-wazuh-*,.wazuh-*?v&h=index,docs.count,pri.store.size&s=pri.store.size:desc&expand_wildcards=all'
```

### Network ports

Allow the following inbound traffic on every Wazuh indexer node:

- **`9200/TCP`** — REST API, over HTTPS. Must be reachable from the Wazuh Manager and Wazuh Dashboard nodes, and from any client that uses the API.
- **`9300/TCP`** — transport, the communication between the nodes of a cluster, over TLS. Must be reachable from every other Wazuh indexer node. A single-node deployment does not need to expose it.

These are the default ports; `http.port` and `transport.port` in `/etc/wazuh-indexer/opensearch.yml` change them.

The Content Manager plugin also connects out to the Wazuh Cyber Threat Intelligence (CTI) API over HTTPS (`443/TCP`) to synchronize content, check for updates and send telemetry. An installation without internet access works without it: it loads the content snapshots included in the package. See [Offline installations](../modules/content-manager/configuration.md#offline-installations). Behind an HTTP proxy, configure the proxy as described in [Outbound HTTP proxy](../modules/content-manager/configuration.md#outbound-http-proxy).
