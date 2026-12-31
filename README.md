# Tracemill Content Library

[![Splunk ESCU detections](https://img.shields.io/endpoint?url=https%3A%2F%2Fdl.tracemill.io%2Flibrary%2Fbadges%2Fsplunk-detections.json)](https://tracemill.io/coverage)
[![Attack scenarios](https://img.shields.io/endpoint?url=https%3A%2F%2Fdl.tracemill.io%2Flibrary%2Fbadges%2Fattack-scenarios.json)](https://tracemill.io/coverage?sort=attack#catalog)
[![ATT&CK techniques](https://img.shields.io/endpoint?url=https%3A%2F%2Fdl.tracemill.io%2Flibrary%2Fbadges%2Fattack-techniques.json)](https://tracemill.io/coverage?sort=technique#catalog)

Open source scenarios, jobs, and event types for validating detective controls end-to-end with [Tracemill](https://tracemill.io).

This library is distributed to end users via `tracemill update` and installed to `~/.tracemill/library/`. Users should not edit the installed copy directly — the entire directory is replaced on each update.

## Quick Start

Install the CLI with Homebrew, or download a binary from the [installation guide](https://tracemill.io/docs/installation):

```bash
brew install tracemill/tap/tracemill
```

Fetch the latest content library into `~/.tracemill/library/`:

```bash
tracemill update
```

Run your first scenario by content ID. With no destination flags, Tracemill writes JSONL to stdout:

```bash
tracemill run scenarios/aws/cloudtrail/delete-trail
```

Preview the same scenario without emitting events:

```bash
tracemill run scenarios/aws/cloudtrail/delete-trail --dry-run
```

Run a job. Jobs orchestrate one or more scenarios and can bind shared pools, loops, matrices, and detection expectations:

```bash
tracemill run jobs/splunk/windows/wineventlog/logon/detect-password-spray-attempts
```

Override job state at invocation time with repeatable `--set key=value` flags. The key must already exist in the job's `state:` block:

```bash
tracemill run jobs/splunk/windows/wineventlog/logon/detect-password-spray-attempts \
  --set src_host=10.10.20.30 \
  --set host=WS-FINANCE-042
```

Send events to Splunk HEC. When `--hec-url` is set, the CLI auto-infers `--target-type splunk` so generated Windows XML matches Splunk ingestion behavior:

```bash
tracemill run jobs/splunk/windows/wineventlog/logon/detect-password-spray-attempts \
  --hec-url https://splunk.example.com:8088 \
  --hec-token your-hec-token
```

Other destinations are available too:

```bash
# S3 in CloudTrail layout
tracemill run scenarios/aws/cloudtrail/delete-trail \
  --s3-bucket cloudtrail-test-events \
  --s3-region us-east-1 \
  --s3-format cloudtrail

```

This is a focused subset of the CLI docs. For every command, flag, destination, environment variable, and content resolution rule, see the [CLI reference](https://tracemill.io/docs/reference/cli).

## What's Included

The library currently includes ready-to-run AWS CloudTrail scenarios, Windows Sysmon scenarios, Windows Event Log scenarios, Microsoft 365 / O365 Management Activity scenarios, Microsoft Entra ID (Azure AD) Monitor sign-in log scenarios, Splunk detection validation jobs, reusable pools, and event-type schemas.

```bash
# Browse installed content after `tracemill update`
find ~/.tracemill/library/scenarios -name '*.yaml'
find ~/.tracemill/library/jobs -name '*.yaml'

# Inspect schemas known to the engine
tracemill list event-types

# Validate local content before opening a PR
tracemill validate --dir .
```

## Content Types

**Scenarios** are atomic and self-contained. A scenario is a single YAML file with no external dependencies — it uses generators, refs, and state, all defined inline.

**Jobs** wire scenarios together with pools, bindings, and concurrency settings. Jobs reference scenarios and shared pools by content ID.

**Pools** are reusable data sources (IP ranges, string lists, inline CSV data) that jobs bind to scenarios at runtime.

CSV-backed pools in this library embed their rows under `csv.data`; do not use `csv.path` or add companion CSV files.

**Event types** declare the schema and engine metadata for a class of generated events. Scenarios reference event types by `id@version` (e.g. `aws.cloudtrail@v1`); the engine validates every emitted event against the declared JSON Schema.

## Repository Structure

Content is organized by type at the top level, then by provider and service, e.g.:
```
scenarios/
  aws/
    asl/
      delete-cloudtrail.yaml                # type: scenario
    cloudtrail/
      delete-trail.yaml                     # type: scenario
    iam/
      create-access-key.yaml                # type: scenario
      discovery-access-denied-burst.yaml    # type: scenario
      update-login-profile.yaml             # type: scenario
    s3/
      put-bucket-lifecycle.yaml             # type: scenario
  gcp/
    cloudfunctions/
      deploy-function-impersonate-sa.yaml   # type: scenario
  o365/
    azure-active-directory/
      advanced-audit-disabled.yaml          # type: scenario
  windows/
    sysmon/
      process-access/
        lsass-dump-procdump.yaml            # type: scenario
        lsass-dump-comsvcs.yaml             # type: scenario
        lsass-access-system-service.yaml    # type: scenario
    wineventlog/
      account-management/
        new-local-admin.yaml                # type: scenario
        user-account-created.yaml           # type: scenario
        local-group-member-added.yaml       # type: scenario
event-types/
  aws/
    asl/
      v1.yaml                              # type: event-type
    cloudtrail/
      v1.yaml                              # type: event-type
  azure/
    monitor-aad/
      v1.yaml                              # type: event-type
  gcp/
    audit/
      v1.yaml                              # type: event-type
  linux/
    auditd/
      v1.yaml                              # type: event-type
    auditd-interpreted/
      v1.yaml                              # type: event-type
    auditd-interpreted-path/
      v1.yaml                              # type: event-type
    sysmon/
      v1.yaml                              # type: event-type
  o365/
    management/
      v1.yaml                              # type: event-type
pools/
  single-letter-exe-names.yaml             # type: pool
jobs/
  splunk/
    aws/
      asl/
        asl-aws-defense-evasion-delete-cloudtrail.yaml  # type: job
      iam/
        aws-iam-accessdenied-discovery-events.yaml  # type: job
      multi-service/
        aws-defense-evasion-impair-security-services.yaml  # type: job
    o365/
      azure-active-directory/
        o365-advanced-audit-disabled.yaml        # type: job
    windows/
      wineventlog/
        logon/
          detect-password-spray-attempts.yaml   # type: job
authoring/
  method.md                                # authoring method (see Authoring Content)
  engine-capabilities.md
  job-authoring.md
  detections/
    splunk-spl.md
```

The `type:` field in each YAML file identifies what it is. The tree structure provides organization, not type disambiguation.

## Content IDs

Every file has a content ID: its path from the repository root, minus the `.yaml` extension. Content IDs are how users and jobs reference content.

| File | Content ID |
|---|---|
| `scenarios/aws/cloudtrail/delete-trail.yaml` | `scenarios/aws/cloudtrail/delete-trail` |
| `scenarios/aws/iam/create-access-key.yaml` | `scenarios/aws/iam/create-access-key` |
| `scenarios/aws/s3/put-bucket-lifecycle.yaml` | `scenarios/aws/s3/put-bucket-lifecycle` |
| `scenarios/o365/azure-active-directory/advanced-audit-disabled.yaml` | `scenarios/o365/azure-active-directory/advanced-audit-disabled` |
| `scenarios/windows/sysmon/dns-query/3cx-ioc-dns-query.yaml` | `scenarios/windows/sysmon/dns-query/3cx-ioc-dns-query` |
| `scenarios/windows/sysmon/process-access/lsass-dump-procdump.yaml` | `scenarios/windows/sysmon/process-access/lsass-dump-procdump` |
| `scenarios/windows/wineventlog/account-management/new-local-admin.yaml` | `scenarios/windows/wineventlog/account-management/new-local-admin` |
| `jobs/splunk/o365/azure-active-directory/o365-advanced-audit-disabled.yaml` | `jobs/splunk/o365/azure-active-directory/o365-advanced-audit-disabled` |
| `jobs/splunk/windows/sysmon/process-access/access-lsass-memory-for-dump.yaml` | `jobs/splunk/windows/sysmon/process-access/access-lsass-memory-for-dump` |
| `jobs/splunk/windows/wineventlog/logon/detect-password-spray-attempts.yaml` | `jobs/splunk/windows/wineventlog/logon/detect-password-spray-attempts` |

Content IDs are stable identifiers. Users reference them in jobs, scripts, and CI pipelines. Renaming or moving a file is a breaking change.

## Directory Taxonomy

The directory path is part of the content ID, so the taxonomy is a contract. Follow these conventions:

- Cloud scenarios: `scenarios/{provider}/{service}/{scenario-name}` — e.g., `scenarios/aws/iam/create-access-key`
- Endpoint scenarios: `scenarios/{platform}/{log-source}/{event-category}/{scenario-name}` — e.g., `scenarios/windows/sysmon/process-access/lsass-dump-procdump`
- Network scenarios: `scenarios/{protocol-or-domain}/{scenario-name}` — e.g., `scenarios/dns/tunneling`
- Jobs: `jobs/{siem}/{vendor}/{product}/{category}/{job-name}` — e.g., `jobs/splunk/windows/wineventlog/logon/detect-password-spray-attempts`. The path mirrors the matching scenario(s) under each SIEM root. Cloud jobs that span multiple services with no single semantic owner go under `jobs/{siem}/{provider}/multi-service/`. See [Jobs](#jobs) for the rationale. Known-gap jobs go under `jobs/{siem}-gaps/` with the same layout; see [Known-gap jobs](#known-gap-jobs).
- Pools: `pools/{pool-name}` — e.g., `pools/windows-auth-profiles`

For cloud providers the service directory (`aws/iam`, `aws/cloudtrail`) already provides
fine-grained grouping. For endpoint log sources (Sysmon, WinEventLog, auditd) an extra
event-category level groups related events together:

| Log source | Event category | Events covered |
|---|---|---|
| `windows/sysmon` | `process-create` | EID 1 |
| `windows/sysmon` | `network-connect` | EID 3 |
| `windows/sysmon` | `process-terminate` | EID 5 |
| `windows/sysmon` | `driver-load` | EID 6 |
| `windows/sysmon` | `image-load` | EID 7 |
| `windows/sysmon` | `create-remote-thread` | EID 8 |
| `windows/sysmon` | `process-access` | EID 10 |
| `windows/sysmon` | `file-create` | EID 11, 15 |
| `windows/sysmon` | `registry` | EID 12, 13, 14 |
| `windows/sysmon` | `named-pipe` | EID 17, 18 |
| `windows/sysmon` | `wmi-event` | EID 19, 20, 21 |
| `windows/sysmon` | `dns-query` | EID 22 |
| `windows/sysmon` | `file-delete` | EID 23, 26 |
| `windows/sysmon` | `clipboard-change` | EID 24 |
| `windows/sysmon` | `file-executable-detected` | EID 29 |
| `windows/powershell` | `script-block` | 4104 |
| `linux/auditd` | `add-user` | ADD_USER records |
| `linux/auditd` | `daemon` | DAEMON_START, DAEMON_END and DAEMON_ABORT records |
| `linux/auditd` | `execve` | EXECVE records |
| `linux/auditd` | `path` | CWD and PATH records of one audit event |
| `linux/auditd` | `proctitle` | PROCTITLE records |
| `linux/auditd` | `service-stop` | SERVICE_STOP records |
| `linux/auditd` | `syscall` | SYSCALL records |
| `suricata/eve` | `http` | HTTP transactions: alert, http, fileinfo and flow records of the flow |
| `windows/wineventlog` | `account-management` | 4720, 4722–4728, 4731–4733, 4738, 4741, 4742, 4781, 4794, 4798 |
| `windows/wineventlog` | `account-logon` | 4768, 4769, 4776 |
| `windows/wineventlog` | `kerberos-authentication-service` | 4768, 4771 |
| `windows/wineventlog` | `directory-service-access` | 4662 |
| `windows/wineventlog` | `directory-service-changes` | 5136, 5137, 5141 |
| `windows/wineventlog` | `file-share` | 5140, 5145 |
| `windows/wineventlog` | `logon` | 4624, 4625, 4627, 4634, 4647, 4648 |
| `windows/wineventlog` | `process-tracking` | 4688, 4689 |
| `windows/wineventlog` | `privilege-use` | 4672, 4673 |
| `windows/wineventlog` | `object-access` | 4656, 4663, 4698, 4699 |
| `windows/wineventlog` | `policy-change` | 4703, 4719, 4946, 4947, 4948, 5447 |
| `windows/wineventlog` | `certification-services` | 4876, 4886, 4887 |
| `windows/wineventlog` | `event-log` | 104, 1102 |
| `windows/wineventlog` | `service-control-manager` | 7036, 7040, 7045 |
| `windows/wineventlog` | `applocker` | 8007 |
| `windows/wineventlog` | `appx-deployment` | 603, 854, 855 |
| `windows/wineventlog` | `capi2` | 70, 81 |
| `windows/wineventlog` | `certificate-services-client` | 1007 |
| `windows/wineventlog` | `iis` | 2282 |
| `windows/wineventlog` | `ntlm` | 8004 |
| `windows/wineventlog` | `print-service` | 808 |
| `windows/wineventlog` | `rdp-client` | 1024 |
| `windows/wineventlog` | `sql-server` | 15457, 17135 |
| `windows/wineventlog` | `windows-defender` | 1116, 1117, 1121, 1122, 5007 |
| `windows/wineventlog` | `wmi-activity` | 5861 |

Current cloud scenarios stay flat at `{provider}/{service}/`. The service segment
(`aws/iam`, `aws/cloudtrail`) already provides fine-grained grouping.
Don't re-encode `mitre.tactics` in the path — those filter through the
`mitre:` block.

For cross-service analytics (e.g. AccessDenied bursts that span many
eventSources) and ConsoleLogin / `signin.amazonaws.com` events, use the
service segment that matches the analytic's semantic owner. AccessDenied
discovery scans file under `aws/iam/` (the analytic is IAM-identity-centric)
even when the underlying events span services.

Multi-event scenarios that span a category (e.g. a 4720 + 4732 sequence) belong in the
category that best describes the detection story. EventID membership is also expressed as
a tag (e.g. `eid10`, `eid4720`) for fine-grained search via `tracemill list scenarios --tags eid10`.

## Event Types

Event type files define the schema and engine metadata for a class of generated events. Every scenario that uses `emit:` with an `event_type:` field relies on an event type definition being present in the content hierarchy.

### Fields

| Field | Required | Description |
|---|---|---|
| `type` | Yes | Must be `event-type`. |
| `id` | Yes | Stable dotted identifier, e.g. `aws.cloudtrail`. Pattern: `^[a-zA-Z][a-zA-Z0-9._-]*$` |
| `version` | Yes | Version label, e.g. `v1`. |
| `full_name` | No | Human-readable display name. |
| `format` | No | Serialisation format. Default: `json`. |
| `xml_envelope` | No | Document shape for XML format: `element` (root name, default `Event`), `attributes` (key-value map on the root), `declaration` (write `<?xml ...?>`, default `true`), `indent` (one indented element per line, default `true`; `false` writes one line) and `order` (per element path, `.` for the root, the order of its children, with `@name` entries ordering attributes; unlisted children follow sorted by name). |
| `schema` | Yes | JSON Schema (draft 2020-12) for the event payload. Validated on every emitted event. |
| `defaults` | No | Default field values merged before scenario overrides. ExprStr supported. |
| `timestamp` | No | Payload field stamped with the logical clock on every emit. Omit to disable clock stamping. |
| `correlation` | Yes | Array of dotted payload paths that together uniquely identify a generated event instance in the SIEM. See below. |
| `splunk` | No | Splunk-specific delivery identity. Holds `source` and `sourcetype` (per-event Splunk source/sourcetype). See below. |

### `correlation`

Declares which payload path(s) the engine uses to identify each generated event for SIEM correlation. Required on every event type.

Each entry is a dotted path into the event payload. The engine walks nested maps using these paths to extract the value; the key stored in the manifest (`correlation_values`) is the **full path** itself:

| Path | Stored key |
|---|---|
| `eventID` | `eventID` |
| `System.EventRecordID` | `System.EventRecordID` |
| `data.insertId` | `data.insertId` |

The SIEM adapter (e.g. the Splunk TA) maps that native path to the field name the SIEM indexes it under, so authors declare native payload paths and need not know SIEM field naming. By default the adapter searches the native dotted path as-is -- correct for JSON surfaces (Splunk indexes `data.insertId` as `data.insertId`). The one exception is the `windows.wineventlog` event type: Splunk's `XmlWinEventLog` extraction flattens nested fields to their leaf (`System.Computer` becomes a flat `Computer`), so the adapter searches the leaf for that event type. `linux.sysmon` is searched by leaf too, and its `System.EventRecordID` as the raw `<EventRecordID>N</EventRecordID>` element text, because the Splunk Add-on for Sysmon for Linux does not extract that field (Tracemill Splunk TA 0.13.0 or later).

Examples:

- Native UUID field: `correlation: [eventID]`
- Composite key: `correlation: [srcaddr, dstaddr, srcport, dstport, protocol]`
- Nested Windows fields: `correlation: [System.Computer, System.Channel, System.EventRecordID]`

Constraints:

- The declared paths must resolve against the payload produced by the scenario. If any intermediate map is missing or any leaf is empty, the event is recorded with a null correlation and excluded from the validation manifest.
- No two paths may be identical -- the registry rejects an event type with a duplicate correlation path (which would produce duplicate keys). Distinct paths that share a trailing segment (e.g. `System.Name` and `EventData.Name`) are fine; they store distinct full-path keys.
- The declared paths must survive SIEM ingestion unchanged. Do not use `tracemill_*` envelope fields — some ingestion tools strip unknown fields.

### `splunk`

Splunk-specific delivery identity for the surface, namespaced under `splunk:` so the
otherwise vendor-neutral event-type schema isn't Splunk-only.

| Field | Type | Description |
|---|---|---|
| `source` | ExprStr | The Splunk source for events of this type, e.g. `o365` or `XmlWinEventLog:${ref.System.Channel}`. Optional. |
| `sourcetype` | ExprStr | The Splunk sourcetype for events of this type, e.g. `aws:cloudtrail`. Optional. |

`source` and `sourcetype` are both intrinsic to the data — `sourcetype` is what Splunk
parses the event *as*, and `source` is where it came from (often load-bearing: e.g.
source-gated Windows detections key on `source=XmlWinEventLog:Security`). Both travel
with each event, which lets a single HEC pipeline carry every event type tagged
correctly — the engine emits them per event, falling back to the pipeline's static
value only when omitted. Each is resolved per emit as an ExprStr, so it can be a literal
or interpolate a payload field (`o365:${ref.Workload}`, `XmlWinEventLog:${ref.System.Channel}`).
Only `host`/`index` remain a pipeline/destination concern and are not declared here.

```yaml
# Literal source + sourcetype
splunk:
  source: o365
  sourcetype: o365:management:activity
```

```yaml
# Interpolated source — sub-typed per event from a payload field
splunk:
  source: "XmlWinEventLog:${ref.System.Channel}"   # → XmlWinEventLog:Security, …
  sourcetype: XmlWinEventLog
```

### XML attribute and text content convention

Event types with `format: xml` use a naming convention in their schema to control how the XMLFormatter renders elements, attributes, and text content:

- **`@key`** — renders as an XML attribute on the parent element.
- **`#text`** — renders as the text content of the parent element.

Keys without a prefix render as child elements (the default).

| Schema shape | XML output |
|---|---|
| `Provider: {"@Name": "Sysmon", "@Guid": "{...}"}` | `<Provider Name="Sysmon" Guid="{...}"/>` |
| `Data: {"@Name": "User", "#text": "SYSTEM"}` | `<Data Name="User">SYSTEM</Data>` |
| `TimeCreated: {"@SystemTime": "2026-04-15T10:00:00Z"}` | `<TimeCreated SystemTime="2026-04-15T10:00:00Z"/>` |
| `EventID: 4624` | `<EventID>4624</EventID>` |

When a map contains only `@`-prefixed keys (no `#text`, no child elements), the formatter produces a self-closing element. When `#text` is present alongside `@` keys, the text becomes the element body. When non-`@` keys coexist with `@` keys, the non-`@` keys render as child elements.

Arrays of maps with `@Name`/`#text` produce repeated elements — this is how `EventData.Data` items render:

```yaml
EventData:
  Data:
    - "@Name": SubjectUserSid
      "#text": S-1-5-18
    - "@Name": LogonType
      "#text": "2"
```

```xml
<EventData>
  <Data Name="SubjectUserSid">S-1-5-18</Data>
  <Data Name="LogonType">2</Data>
</EventData>
```

This convention is handled entirely by the XMLFormatter — it is not specific to any event type. Schema authors use it to produce native XML shapes (Windows Event Log, etc.) without requiring event-type-specific formatter logic.

### Adding a new event type

1. Create `event-types/{provider}/{service}/v1.yaml` (or the appropriate version).
2. Declare `correlation` pointing to the field(s) that uniquely identify each event instance in the SIEM.
3. Define a `schema` that matches real event payloads from that source. Use `additionalProperties: true` to stay compatible with source-specific variations.
4. Mark required fields conservatively — follow the source's own documentation. Fields that appear in all real events but are documented as optional should be kept optional.

```yaml
type: event-type
id: aws.cloudtrail
version: v1
full_name: AWS CloudTrail Management Event

timestamp: eventTime
correlation: [eventID]

defaults:
  eventVersion: "1.08"
  eventTime: gen.timestamp()

schema:
  $schema: https://json-schema.org/draft/2020-12/schema
  type: object
  required: [eventID, eventTime, eventSource, eventName]
  properties:
    eventID:
      type: string
      description: CloudTrail-generated GUID uniquely identifying each event.
    eventTime:
      type: string
    eventSource:
      type: string
    eventName:
      type: string
  additionalProperties: true
```

## Jobs

Job YAMLs that exercise scenarios against SIEM detections. The path
mirrors the scenarios tree under each SIEM root, so a job sits next to
the scenarios it consumes. The exact shape depends on the scenario kind:

| Scenario kind | Job path | Example |
|---|---|---|
| Endpoint (Sysmon, WinEventLog, auditd, ...) | `jobs/{siem}/{platform}/{log-source}/{event-category}/{job-slug}.yaml` | `jobs/splunk/windows/wineventlog/logon/detect-password-spray-attempts` |
| Cloud (AWS, GCP, Azure, ...) | `jobs/{siem}/{provider}/{service}/{job-slug}.yaml` | `jobs/splunk/aws/iam/aws-iam-accessdenied-discovery-events` |
| Cloud, multi-service (no single owner) | `jobs/{siem}/{provider}/multi-service/{job-slug}.yaml` | `jobs/splunk/aws/multi-service/aws-defense-evasion-impair-security-services` |

Cloud jobs stay flat at `{provider}/{service}/`. MITRE tactic / technique
is captured in the `mitre:` block, not the path.

Every job carries a top-level `name` -- a customer-facing **Test name** that
describes the behavior exercised (e.g. `AWS S3 exfiltration by anomalous read
volume`). It is display metadata: independent of `job_content_id` and of the
detection title, and normalized-unique (trim, collapse whitespace, case-fold)
across the public library.

A Splunk job can record one Detection in a top-level `detection:` block --
provenance linking the Test to its detective control: a Splunk security_content /
ESCU entry by `id` (the catalog UUID) + `name` -- the exact native saved-search
title in `ESCU - <name> - Rule` form -- or a `custom` rule carrying its `spl`
inline. Detection is optional even when workloads declare `expected: alert` or
`expected: none`; those expectations still produce Test outcomes without
Detection attribution. Workload-level `expectation.detection` declarations are
not allowed.

For cloud jobs whose workloads span multiple service directories, apply
this rule in order:

1. **Semantic owner.** If the detection's logic is centered on a single
   service (identity-centric, GuardDuty-finding-centric, etc.), file the
   job under that service even when some workloads emit from other
   services. This mirrors the scenarios rule: AccessDenied discovery
   jobs live under `aws/iam/` because the analytic is IAM-centric.
2. **Otherwise, `multi-service/`.** When workloads span 2+ service
   directories and no single service is the analytic's semantic center,
   file under `jobs/{siem}/{provider}/multi-service/{job-slug}.yaml`.
   The bucket signals that the path does not name a service; readers
   open the file to see which services are exercised.

### Known-gap jobs

A job whose attack the stock detection provably misses lives under a second
root, `jobs/{siem}-gaps/`, which mirrors the stock tree below it (e.g.
`jobs/splunk-gaps/windows/sysmon/process-create/{job-slug}.yaml`). The root
is what marks a job as a known gap; there is no separate field. A gap job
expects the outcome the detection should produce: `expected: alert` for an
attack the detection misses, `expected: none` for benign activity it
wrongly alerts on. Its Test therefore fails for as long as the detection
has the gap. Its `name` is the stock Test name followed by `(known gap)`,
and its description says why the detection gets it wrong. Scenarios are
shared with the stock tree. `scripts/coverage-tally.sh` leaves gap jobs out
of the coverage tally.

The SIEM segment (`splunk`, eventually `elastic`, `sentinel`, `chronicle` etc.) 
is the first axis because most users reach for jobs by SIEM
backend first ("show me the Splunk validation jobs"). Currently
populated for Splunk; sibling trees follow when those backends are in
scope.

## Tags and MITRE ATT&CK Metadata

Every content file supports a `tags` array and an optional `mitre` block.

### MITRE block

- **`mitre.tactics`** — one or more ATT&CK tactic slugs: `initial-access`, `execution`, `persistence`, `privilege-escalation`, `defense-evasion`,`defense-impairment`, `credential-access`, `discovery`, `lateral-movement`, `collection`, `exfiltration`, `impact`.
- **`mitre.techniques`** — one or more ATT&CK technique or sub-technique IDs (e.g., `T1078`, `T1562.008`, `T1485.001`).

The block is present on attack scenarios and omitted on benign scenarios — that absence is the canonical attack/benign signal, so an explicit `attack` / `benign` tag would just re-encode existing structure.

### Tags

Tags are an *index* on top of fields the corpus already encodes (path, `mitre:`, scenario slug). Use them only for cross-cutting dimensions the path doesn't capture:

| Dimension | When | Values |
|---|---|---|
| Identifier | when the file path doesn't already encode it | `eid<N>` for Windows event logs — the path uses semantic category names (`process-access`, `dns-query`), so the numeric tag is the bridge for `tracemill list scenarios --tags eid10`. **Skip when the filename slug IS the identifier**, e.g. `aws/cloudtrail/delete-trail.yaml` already encodes `delete-trail` in the path. |
| Threat | optional, multi | kebab-case campaign / actor / incident name (`3cx`, `solarwinds`, `apt29`, `lockbit`). Only when the entry specifically mirrors a named campaign — not for generic technique simulation. |
| Tool | optional, multi | kebab-case adversary tool name (`procdump`, `comsvcs`, `mimikatz`, `rclone`). Only when the scenario emits artifacts unique to a named tool (image path, call-trace DLL set, distinctive command-line). |
| CVE | optional, multi | `cve-YYYY-NNNNN` form, lowercase prefix to match the kebab-case convention (`cve-2023-29059`, not `CVE-2023-29059`). Only when the entry exercises behaviour tied to a specific assigned CVE. |
| Requirement | jobs only, optional, multi | `requires-<x>` from this fixed list: `requires-splunk-es-assets` (the rule needs Enterprise Security asset data: a lookup definition such as `asset_lookup_by_str`, which errors when absent, or a value from that data, such as `dest_category=domain_controller`), `requires-sa-admon` (the rule needs SA-admon's `admon_groups_def` and its values). Only when the stock rule cannot fire on a Splunk deployment without that add-on. Such a job passes only on a lab that supplies the lookup or data, so its result means "fires when that add-on's data is configured". |

If none of those dimensions applies, omit `tags:` entirely. Most jobs end up here.

**Don't tag:**

- Anything already in the file path — provider, service, event-category, SIEM, vendor, product. All filterable via the path. (The scenario slug itself is treated separately by the Identifier row's "skip when the filename slug IS the identifier" rule. Threat / Tool / CVE values may legitimately overlap with the slug as substrings — `3cx` on `3cx-ioc-dns-query.yaml`, `procdump` on `lsass-dump-procdump.yaml` — because they're cross-cutting taxonomy dimensions, not slug duplicates.)
- Anything in the `mitre:` block — tactics or technique IDs. Filter via `mitre.tactics[]` / `mitre.techniques[]`.
- Attack / benign role — inferable from `mitre:` presence (`yq 'select(.mitre != null)'` for attacks, `select(.mitre == null)` for benigns).
- Validation tier on jobs — `workloads[].expectation.correlation` already encodes it structurally.
- Free-form behavioural hints (`auth`, `network`, `evasion`, `supply-chain`) — they overlap with MITRE vocabulary and have no agreed shared spelling.
- The SIEM platform (`splunk`) on a job — it's the first segment of the job path.

### Examples

Attack scenario tied to a named campaign with an assigned CVE:

```yaml
# scenarios/windows/sysmon/dns-query/3cx-ioc-dns-query.yaml
tags: [eid22, 3cx, cve-2023-29059]
mitre:
  tactics: [initial-access]
  techniques: [T1195.002]
```

Attack scenario where a specific tool produces the artifact:

```yaml
# scenarios/windows/sysmon/process-access/lsass-dump-procdump.yaml
tags: [eid10, procdump]
mitre:
  tactics: [credential-access]
  techniques: [T1003.001]
```

Benign control — no `mitre:` block (signals benign), only the identifier tag:

```yaml
# scenarios/windows/sysmon/process-access/lsass-access-system-service.yaml
tags: [eid10]
```

Cloud-API scenario — the path encodes the action, no threat/tool/CVE applies, `tags:` is omitted entirely:

```yaml
# scenarios/aws/cloudtrail/delete-trail.yaml
mitre:
  tactics: [defense-evasion]
  techniques: [T1562.008]
```

Compound behavior maps to multiple tactics and techniques:

```yaml
# scenarios/aws/s3/put-bucket-lifecycle.yaml
mitre:
  tactics: [defense-evasion, impact]
  techniques: [T1562.008, T1485.001]
```

Job tagged with a campaign + CVE:

```yaml
# jobs/splunk/windows/sysmon/dns-query/3cx-supply-chain-attack-network-indicators.yaml
tags: [3cx, cve-2023-29059]
```

Typical job with no cross-cutting dimension — `tags:` field omitted entirely:

```yaml
# jobs/splunk/windows/wineventlog/logon/detect-password-spray-attempts.yaml
# (no `tags:` field)
mitre:
  tactics: [credential-access]
  techniques: ["T1110.003"]
```

## File Naming Conventions

- Kebab-case, lowercase: `brute-force.yaml`
- `.yaml` extension for all YAML content, no type suffixes (no `.pool.yaml` or `.job.yaml`)
- Describe the security behavior, not the log format: `lsass-dump-procdump.yaml`, not `eid10-lsass-access.yaml`
- Don't repeat the directory context: `lsass-dump-procdump.yaml`, not `sysmon-lsass-dump-procdump.yaml`
- Benign controls are named for what they actually model, not labelled with a `-benign` suffix: `lsass-access-system-service.yaml`, `user-account-created.yaml`
- Variant suffix when needed to distinguish tools or techniques: `lsass-dump-comsvcs.yaml`, `brute-force-slow.yaml`

## Job References

Library jobs reference scenarios and pools by content ID. For project-local CLI use, values starting with `./`, `/`, or `~` are file paths; other values resolve as content IDs through the content layers.

```yaml
type: job

workloads:
  - scenario: scenarios/aws/cloudtrail/delete-trail
    bindings:
      account_id: ref.account_id

  - scenario: scenarios/aws/iam/create-access-key
    bindings:
      account_id: ref.account_id
```

## Authoring Content

`authoring/` holds the scenario-authoring method: `method.md` (the steps
from a sample dataset to validated, fidelity-checked scenarios and jobs)
and the guides it points at (`engine-capabilities.md`, `job-authoring.md`,
`detections/splunk-spl.md`). It is tool-neutral -- it names operations, not
commands -- so the same method backs every authoring surface.

The `scenario-authoring` skill (`.claude/skills/scenario-authoring/`) is the
command-line binding: it maps each method step to `tracemill author`,
`tracemill validate`, and `tracemill run scenario`, and needs CLI 0.11.7 or
later. The skill checks that version itself; `min_cli_version` in
`library.json` is the engine minimum for the content and is not raised for
authoring tools.

## Releasing

Releases are driven by the `release.yml` GitHub Actions workflow, triggered by pushing a `lib-v*` tag.

```bash
git tag lib-v2026.03.21
git push origin lib-v2026.03.21
```

The workflow first checks the declared engine versions (see [Engine versions](#engine-versions)), then:
1. Creates a `library.tar.gz` archive (excluding `.git`, `.github`, `LICENSE`, `README.md`, `library.json`)
2. Computes the SHA-256 digest
3. Reads `min_cli_version` from `library.json`
4. Builds a `version.json` manifest with version, revision (the release's commit SHA), sha256, min_cli_version, and published_at
5. Uploads to S3: the versioned archive (`library/{version}/`), then the manifest (`library/version.json`)

The versioned archive is written with a conditional put and is never overwritten:
a consumer that pinned a version has already verified its `sha256`. A re-run of a
published tag therefore fails. Same-day re-releases take a `.N` suffix:
`lib-v2026.03.21.1`.

Manifest promotion is forward-only: the workflow refuses to publish a
`version.json` older than the one already live, so re-running a stale tag cannot
roll consumers back. To roll content back, tag the older tree at a new, higher
calendar version.

### Engine versions

Content that needs a newer engine says so in the file that uses the feature (a new generator, a new YAML field, etc.):

```yaml
min_engine_version: 0.12.1
```

- Set it on the job, scenario, event type or pool file that uses the feature, not on the files that reference it. A job needs the highest version declared by the files it uses.
- Leave it out everywhere else.
- In the same PR, raise `min_cli_version` in `library.json` if it is lower. It is the CLI version needed to read the whole library, so it is never below a declared version.
- The lowest value allowed is 0.12.0, because older engines reject a file that has this field.
- Tooling and CI do not raise `min_cli_version`. If a script or workflow needs a newer CLI than the content does, pin that version in the workflow.

`scripts/check-engine-versions.sh` checks this in CI and before a release. On a pull request it also rejects a raise of `min_cli_version` that no file declares.

## License

Apache 2.0
