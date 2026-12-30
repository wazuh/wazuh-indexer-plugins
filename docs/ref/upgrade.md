# Upgrade

This section guides you through the upgrade process of the Wazuh indexer.

The Wazuh indexer cluster remains operational throughout the upgrade. The rolling upgrade process allows nodes to be updated one at a time, ensuring continuous service availability and minimizing disruptions. The steps detailed in the following sections apply to both single-node and multi-node Wazuh indexer clusters. For multi-node Wazuh indexer clusters, repeat the steps of [Preparing the upgrade](#preparing-the-upgrade) and [Upgrading the Wazuh indexer nodes](#upgrading-the-wazuh-indexer-nodes) on every node, one node at a time.

This procedure upgrades a 5.x cluster. A 4.x cluster cannot be upgraded to 5.x: moving to 5.x is a migration to a new cluster. See [Migration guide](../guide/migration/index.md).

> **Note**:
> This documentation assumes you are already provisioned with a wazuh-indexer package through any of the possible methods:
>   - [Local package generation](../dev/build-packages.md) (recommended).
>   - [GH Workflows artifacts](https://github.com/wazuh/wazuh-indexer/actions).
>   - [Staging S3 buckets](./getting-started/packages.md)

## Preparing the upgrade

Perform the following steps before stopping each node, on any of the Wazuh indexer nodes, replacing `$WAZUH_INDEXER_IP_ADDRESS`, `$USERNAME`, and `$PASSWORD`.

1. Disable shard replication to prevent shard replicas from being created while Wazuh indexer nodes are being taken offline for the upgrade.

    ```bash
    curl -X PUT "https://$WAZUH_INDEXER_IP_ADDRESS:9200/_cluster/settings" \
    -u $USERNAME:$PASSWORD -k -H "Content-Type: application/json" -d '
    {
        "persistent": {
            "cluster.routing.allocation.enable": "primaries"
        }
    }'
    ```

    **Output**

    ```bash
    {
      "acknowledged": true,
      "persistent": {
        "cluster": {
          "routing": {
            "allocation": {
              "enable": "primaries"
            }
          }
        }
      },
      "transient": {}
    }
    ```

1. Perform a flush operation on the cluster to commit transaction log entries to the index.

    ```bash
    curl -X POST "https://$WAZUH_INDEXER_IP_ADDRESS:9200/_flush" -u $USERNAME:$PASSWORD -k
    ```

    **Output**

    ```bash
    {
    "_shards" : {
        "total" : 19,
        "successful" : 19,
        "failed" : 0
       }
    }
    ```

## Upgrading the Wazuh indexer nodes

1. Stop the Wazuh indexer service.

    **Systemd**

    ```bash
    systemctl stop wazuh-indexer
    ```

    **SysV**

    ```bash
    service wazuh-indexer stop
    ```

2. Upgrade the Wazuh indexer to the latest version.

    **rpm**

    ```bash
    rpm -ivh --replacepkgs wazuh-indexer-<VERSION>.rpm
    ```

    **dpkg**

    ```bash
    dpkg -i wazuh-indexer-<VERSION>.deb
    ```

3. Restart the Wazuh indexer service.

    **Systemd**

    ```bash
    systemctl enable --now wazuh-indexer
    ```

    **SysV**

    Choose one option according to the operating system used.

    a. RPM-based operating system:

    ```bash
    chkconfig --add wazuh-indexer
    service wazuh-indexer start
    ```

    b. Debian-based operating system:

    ```bash
    update-rc.d wazuh-indexer defaults 95 10
    service wazuh-indexer start
    ```

4. Once the node is back in the cluster, re-enable shard allocation, so it gets its shard replicas again.

    ```bash
    curl -X PUT "https://$WAZUH_INDEXER_IP_ADDRESS:9200/_cluster/settings" \
    -u $USERNAME:$PASSWORD -k -H "Content-Type: application/json" -d '
    {
        "persistent": {
            "cluster.routing.allocation.enable": "all"
        }
    }
    '
    ```

    **Output**

    ```bash
    {
        "acknowledged" : true,
        "persistent" : {
            "cluster" : {
            "routing" : {
                "allocation" : {
                "enable" : "all"
                }
            }
            }
        },
        "transient" : {}
    }
    ```

5. Wait until the status of the cluster is `green` before you stop the next node.

    ```bash
    curl -k -u $USERNAME:$PASSWORD "https://$WAZUH_INDEXER_IP_ADDRESS:9200/_cluster/health?wait_for_status=green&timeout=60s&pretty"
    ```

    Repeat the request while it answers `"timed_out" : true`.

    > **Warning**:
    > Do not stop the next node before that. An index written while a node was down has its latest data only on the other nodes, until the replicas of that node are rebuilt. If the node that holds the only up-to-date copy is stopped first, the index is unavailable until that node is back.

    When the new version includes a newer OpenSearch version, the replicas of the shards that are on an upgraded node cannot be allocated on a node that is not upgraded yet, and the cluster can stay `yellow` until more nodes are upgraded. In that case, go on with the next node once `initializing_shards` and `relocating_shards` are `0` and `unassigned_shards` no longer decreases.

Repeat the steps from [Preparing the upgrade](#preparing-the-upgrade) on each of the remaining Wazuh indexer nodes before proceeding to the [post-upgrade actions](#post-upgrade-actions).

## Automatic index upgrades

Once the upgraded cluster elects a cluster manager, the Setup plugin brings every index it manages to the schema the new version ships, with no manual action: compatible mapping and settings changes are applied in place, a data stream whose change is breaking is rolled over, and a stateful index whose change is breaking is rebuilt. See [Schema upgrades](./modules/setup/architecture.md#schema-upgrades) for the mechanism.

A rebuild copies the index into a new one behind its write alias and deletes the old one afterwards, so **while it runs the cluster temporarily holds two copies of that index and needs that much free disk**. Writes to the index are blocked only for a final incremental copy and the alias flip — the bulk of the copy runs with writes flowing — and reads work throughout. Rebuilds run one index at a time, and one interrupted by a restart, or by a change of cluster manager, resumes where it stopped.

When some documents cannot be copied into the new schema, the rebuild keeps the old index instead of deleting it, since it holds the only copy of them: read-only, hidden, and named in the log together with the ids of those documents. It goes on holding its disk space, and it shows only when hidden indices are listed:

```bash
curl -k -u $USERNAME:$PASSWORD "https://$WAZUH_INDEXER_IP_ADDRESS:9200/_cat/indices/wazuh-states-*?v&expand_wildcards=all"
```

It stays until the next rebuild of that index replaces it, so recover what you need from it before then, or delete it once you no longer do.

The progress is recorded in the `.wazuh-setup-status` index, one document per index:

```bash
curl -k -u $USERNAME:$PASSWORD "https://$WAZUH_INDEXER_IP_ADDRESS:9200/.wazuh-setup-status/_search?q=NOT%20status:up_to_date&pretty"
```

The marker document (`/.wazuh-setup-status/_doc/setup-status`) turns `ready` once every index the Content Manager uses is at the shipped version, and the Content Manager defers its own startup work until then. The rebuilds of the stateful indices do not hold it: a pending or failed one shows in its own record and in the log, and the next boot retries it.

## Post-upgrade actions

Perform the following steps on any of the Wazuh indexer nodes replacing `$WAZUH_INDEXER_IP_ADDRESS`, `$USERNAME`, and `$PASSWORD`.

1. Check that the newly upgraded Wazuh indexer nodes are in the cluster.

    ```bash
    curl -k -u $USERNAME:$PASSWORD https://$WAZUH_INDEXER_IP_ADDRESS:9200/_cat/nodes?v
    ```

    **Output**

    ```bash
    ip         heap.percent ram.percent cpu load_1m load_5m load_15m node.role node.roles                                        cluster_manager name
    172.18.0.3           34          86  32    6.67    5.30     2.53 dimr      cluster_manager,data,ingest,remote_cluster_client -               wazuh2.indexer
    172.18.0.4           21          86  32    6.67    5.30     2.53 dimr      cluster_manager,data,ingest,remote_cluster_client *               wazuh1.indexer
    172.18.0.2           16          86  32    6.67    5.30     2.53 dimr      cluster_manager,data,ingest,remote_cluster_client -               wazuh3.indexer
    ```

2. Check that the Setup plugin has finished. The status is `ready` once it has.

    ```bash
    curl -k -u $USERNAME:$PASSWORD "https://$WAZUH_INDEXER_IP_ADDRESS:9200/.wazuh-setup-status/_doc/setup-status?filter_path=_source"
    ```

    **Output**

    ```bash
    {"_source":{"status":"ready","timestamp":"2026-12-30T15:43:59.901512846Z"}}
    ```

    See [Readiness marker](./modules/setup/architecture.md#readiness-marker) for the other values.
