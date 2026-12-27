# Operate a deployment

These pages cover running mquery in production. Each one is a single task and can be read on its own.

| Task | Page |
| --- | --- |
| Choose disks, memory, a TLS proxy and image tags | [Deploy for production](deploy.md) |
| Sign users in through OpenID Connect and give them roles | [Turn on authentication](enable-auth.md) |
| Watch health, the corpus, metrics and logs | [Monitor](monitor.md) |
| Back up the database and index, and restore them | [Back up and restore](backup-and-restore.md) |
| Move to a new version, or go back | [Upgrade and roll back](upgrade.md) |
| Try 2.0 next to a running mquery 1.x, then switch | [Test 2.0 beside an older mquery](move-from-1x.md) |
| Keep the small parts of the index on an NVMe | [Put the index on a fast disk](fast-disk.md) |
| Measure mquery on a public corpus slice | [Run the benchmark](benchmark.md) |

Adding samples and rolling the index back are in [Add samples](add-samples.md).

## Related

- [Architecture](../concepts/architecture.md)
- [Index client](../internals/index-client.md)
- [Compose files](../reference/compose.md)
- [Configuration](../reference/configuration.md)
