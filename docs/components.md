# components

There are four main independent components in mquery deployments:

- web frontend
- daemons (also called "agents" or "workers")
- UrsaDB (backend database)
- PostgreSQL

In a normal situation, there is one web frontend, one shared PostgreSQL database, and
for every UrsaDB instance, there is a group of one or more agents dedicated to
it:

![](./distributed.png)

In most small-to-medium sized deployments there is only one ursadb instance, and
all workers are assigned to it.

More complex configurations are possible, for example, consider this deployment
with internal and external sample index:

![](./distribured-rev.png)

### Web frontend (mquery)

Mquery is a standard web application written in Python (using the
Fastapi framework).

It talks with PostgreSQL directly, and queues tasks for the workers there.

For some administrative tasks (like checking ongoing tasks) it also sends requests
to UrsaDB directly.

### Mquery daemon (agent)

The workhorse of the entire setup. There must be at least one daemon for
every UrsaDB instance. Daemon's tasks include querying the assigned UrsaDB
instance for samples and running YARA rules on candidate samples.

### PostgreSQL

The shared database of the web frontend and the daemons. It holds the
searches, their results and the configuration, and it is the work queue:
daemons lease search steps from it.

### UrsaDB

Ursadb is a [separate project](https://github.com/CERT-Polska/ursadb), used in
mquery as a backend database to optimise YARA rules. Ursadb itself has no
understanding of YARA syntax, so all rules are first transpiled by mquery to
a simpler Ursadb syntax before a query.
