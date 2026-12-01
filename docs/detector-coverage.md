# Detector and Git scope matrix

| V0 detector | Boundary |
|---|---|
| Synthetic fixture | Test control only |
| GitHub token shape | Format match, not validity |
| AWS access-key shape | Format match, not validity |
| Private-key header | Header, not transformed/encrypted secrets |
| Credential-shaped paths | Naming signal, not proof |

| Phase | Inspected | Not claimed |
|---|---|---|
| Worktree | Tracked and non-ignored untracked files | Ignored files, other worktrees |
| Index | Staged content | External stores |
| History | Blobs reachable from local/fetched refs | Unfetched or unreachable objects |
| Size | Individual files/blobs up to 2 MiB | Oversized yields INDETERMINATE |

[Architecture](ARCHITECTURE.md) and [publication gate](CI_GATE_V02.md) define the contract. CI proves clean, historical-only and incomplete-scope controls. PASS is limited to declared coverage; findings are redacted. Do not test credentials by using them. No complete secret detection or throughput guarantee.
