# Deep dive

These pages are for contributors. They describe how the parts of mquery
work together, with the code paths and the measured numbers behind the
design. They are not needed to run a search.

![A hunt from submission through admission, Postgres, lanes, the index, scan workers, the certificate and the canary](../img/deep-dive-hunt.svg)

Start with [how a search runs](../explanation/how-a-search-runs.md) for the
short version. Then read:

- [Translator](translator.md): how a YARA rule becomes an index query and
  why the query never drops a true match.
- [Admission and lanes](lanes.md): how a rule is accepted, priced and put in
  a lane, and how the shared sweep works.
- [Scan workers](scanning.md): how batches are leased and scanned, and what
  a verdict means.
- [Certificates and canaries](certificates.md): what a hunt records and how
  exclusions are audited.
- [Livehunt](livehunt.md): how standing rule sets follow catalog ids.

Numbers marked "measured in a cloud container, estimate" come from runs on
a small cloud machine with four virtual CPUs. They show order of magnitude,
not the performance of your hardware.
