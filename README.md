# namespace-forensics

Read-only Linux namespace topology and process isolation observation. Version 1.1.0. Go 1.27 target; standard library only. GPL-3.0.

## Usage

```sh
go run main.go scan --all
go run main.go inspect --pid 1 --output -
go run main.go scan --podman
go run main.go capabilities
go run main.go topology
go run main.go audit
go run main.go dashboard --interval 3s
go run main.go watch --interval 5s --count 5
go run main.go scan --output baseline.json
go run main.go scan --output current.json
go run main.go diff --baseline baseline.json --input current.json
go run main.go report --input current.json
```

Namespace sharing is relative to visible PID 1, not necessarily the physical host. Findings are observations, not proof of compromise. Permissions, process churn and procfs restrictions affect coverage. Partial scans suppress lifecycle additions/removals when the corresponding baseline/current coverage is incomplete. Namespace differences can still reflect visibility changes. Comparisons require matching known boot IDs; older snapshots without boot IDs cannot be compared. Fingerprints detect changes but are not authenticated signatures. Command lines are opt-in and may contain secrets; snapshots can also contain sensitive paths and security metadata. Podman inventory reflects the invoking user's engine context and is not a complete host inventory. The dashboard uses ASCII bars and refreshes on terminals. The audit command shows the existing informational findings, not a policy compliance verdict. UID/GID mappings are collected when readable. Only effective capabilities are decoded; other masks remain raw. Tested with Go 1.23.2 in a Linux container, not Go 1.27 or a live Podman engine.
