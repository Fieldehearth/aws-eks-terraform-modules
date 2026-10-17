# Production AWS Infrastructure, Terraform State & Kubernetes Workloads

Production AWS Infrastructure, Terraform State & Kubernetes Workloads — production Agent Skills (aws, terraform, kubernetes, docker, ci-cd-pipeline) with zero-dependency Node.js workspace baseline diagnostics.

- **Repository**: `Fieldehearth/aws-eks-terraform-modules`
- **Skills**: 7 domain-native Agent Skills
- **Stacks**: AWS ECS Fargate / Least-Privilege IAM, Circuit Breaker Rollback & Secrets Manager (1), Azure Bicep / Entra Managed Identity, Key Vault RBAC & Container Apps (1), Dockerfile / BuildKit Multi-Stage, Cache Mounts & Distroless Non-Root Images (1), GitHub Actions YAML / OIDC, SHA-Pinned Supply Chain & Digest Promotion (1), Kubernetes Manifests / Pod Security Restricted, PDB & NetworkPolicy (1), Terraform HCL >= 1.9 / Remote State Locking, KMS Encryption, Validation & Check Blocks (1), TypeScript / Node Crypto HMAC Webhook Verification, Strict CSP Nonces & SSRF Guards (1)
- **Diagnostic Runtime**: Node.js ESM built-ins only (`node:fs`, `node:path`) — zero external dependencies, zero network calls, zero subprocesses
- **License**: [MIT](./LICENSE)

## Quick Install

Install the full skill pack with the Agent Skills CLI:

```bash
npx skills add Fieldehearth/aws-eks-terraform-modules
```

List available skills or install specific skills selectively:

```bash
npx skills add Fieldehearth/aws-eks-terraform-modules --list
npx skills add Fieldehearth/aws-eks-terraform-modules --skill aws
npx skills add Fieldehearth/aws-eks-terraform-modules --skill aws --skill terraform
```

## Skills Catalog

| # | Skill | Title | Category | Stack Profile | Diagnostic Script | Install Command |
| ---: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | [`aws`](./skills/aws/SKILL.md) | AWS | Cloud Platforms | AWS ECS Fargate / Least-Privilege IAM, Circuit Breaker Rollback & Secrets Manager | [`check-aws.mjs`](./skills/aws/scripts/check-aws.mjs) | `npx skills add Fieldehearth/aws-eks-terraform-modules --skill aws` |
| 2 | [`terraform`](./skills/terraform/SKILL.md) | Terraform | Infrastructure as Code | Terraform HCL >= 1.9 / Remote State Locking, KMS Encryption, Validation & Check Blocks | [`check-terraform.mjs`](./skills/terraform/scripts/check-terraform.mjs) | `npx skills add Fieldehearth/aws-eks-terraform-modules --skill terraform` |
| 3 | [`kubernetes`](./skills/kubernetes/SKILL.md) | Kubernetes | Containers & Orchestration | Kubernetes Manifests / Pod Security Restricted, PDB & NetworkPolicy | [`check-kubernetes.mjs`](./skills/kubernetes/scripts/check-kubernetes.mjs) | `npx skills add Fieldehearth/aws-eks-terraform-modules --skill kubernetes` |
| 4 | [`docker`](./skills/docker/SKILL.md) | Docker | Containers & Orchestration | Dockerfile / BuildKit Multi-Stage, Cache Mounts & Distroless Non-Root Images | [`check-docker.mjs`](./skills/docker/scripts/check-docker.mjs) | `npx skills add Fieldehearth/aws-eks-terraform-modules --skill docker` |
| 5 | [`ci-cd-pipeline`](./skills/ci-cd-pipeline/SKILL.md) | CI CD Pipeline | CI CD Automation | GitHub Actions YAML / OIDC, SHA-Pinned Supply Chain & Digest Promotion | [`check-ci-cd-pipeline.mjs`](./skills/ci-cd-pipeline/scripts/check-ci-cd-pipeline.mjs) | `npx skills add Fieldehearth/aws-eks-terraform-modules --skill ci-cd-pipeline` |
| 6 | [`security`](./skills/security/SKILL.md) | Security | Auth Identity And Security | TypeScript / Node Crypto HMAC Webhook Verification, Strict CSP Nonces & SSRF Guards | [`check-security.mjs`](./skills/security/scripts/check-security.mjs) | `npx skills add Fieldehearth/aws-eks-terraform-modules --skill security` |
| 7 | [`azure`](./skills/azure/SKILL.md) | Azure | Cloud Platforms | Azure Bicep / Entra Managed Identity, Key Vault RBAC & Container Apps | [`check-azure.mjs`](./skills/azure/scripts/check-azure.mjs) | `npx skills add Fieldehearth/aws-eks-terraform-modules --skill azure` |

## Skill Summaries & References

| Skill | Summary | References |
| :--- | :--- | :--- |
| [`aws`](./skills/aws/SKILL.md) | Production Amazon Web Services workload architecture combining separated ECS task/execution IAM roles, deployment circuit breakers with auto-rollback, Secrets Manager injection, private subnets, and autoscaling. | [Architecture](./skills/aws/references/architecture-rules.md) · [Checklist](./skills/aws/references/verification-checklist.md) |
| [`terraform`](./skills/terraform/SKILL.md) | Production Terraform Infrastructure-as-Code engineering enforcing pinned providers, encrypted locked remote state, input `validation` blocks, continuous `check` assertions, safe `moved` refactors, and drift hygiene. | [Architecture](./skills/terraform/references/architecture-rules.md) · [Checklist](./skills/terraform/references/verification-checklist.md) |
| [`kubernetes`](./skills/kubernetes/SKILL.md) | Production Kubernetes workload engineering enforcing Restricted Pod Security Standards, immutable image digests, topology spread, graceful SIGTERM drainage, PodDisruptionBudgets, and default-deny NetworkPolicies. | [Architecture](./skills/kubernetes/references/architecture-rules.md) · [Checklist](./skills/kubernetes/references/verification-checklist.md) |
| [`docker`](./skills/docker/SKILL.md) | Production container image engineering using BuildKit multi-stage Dockerfiles, digest-pinned base images, deterministic layer caching, credential mounts, non-root distroless runtimes, and `.dockerignore` hygiene. | [Architecture](./skills/docker/references/architecture-rules.md) · [Checklist](./skills/docker/references/verification-checklist.md) |
| [`ci-cd-pipeline`](./skills/ci-cd-pipeline/SKILL.md) | Production CI/CD pipeline design in GitHub Actions enforcing commit-SHA pinned actions, least-privilege permissions, deterministic builds, SLSA provenance attestations, and digest promotion. | [Architecture](./skills/ci-cd-pipeline/references/architecture-rules.md) · [Checklist](./skills/ci-cd-pipeline/references/verification-checklist.md) |
| [`security`](./skills/security/SKILL.md) | Production application security engineering covering constant-time HMAC webhook verification with replay windows, nonce-based Content Security Policy headers, SSRF outbound egress allowlisting, and fail-closed validation. | [Architecture](./skills/security/references/architecture-rules.md) · [Checklist](./skills/security/references/verification-checklist.md) |
| [`azure`](./skills/azure/SKILL.md) | Production Microsoft Azure infrastructure engineering using modular Bicep templates, user-assigned Managed Identities, Key Vault RBAC secret references, private VNet integration, and zone-redundant workloads. | [Architecture](./skills/azure/references/architecture-rules.md) · [Checklist](./skills/azure/references/verification-checklist.md) |

## Repository Layout

Every skill lives under `skills/<slug>/` with five self-contained files:

```text
aws-eks-terraform-modules/
├── README.md
├── LICENSE
├── .gitignore
└── skills/
    └── aws/
        ├── SKILL.md
        ├── package.json
        ├── scripts/check-aws.mjs
        └── references/
            ├── architecture-rules.md
            └── verification-checklist.md
```

## Local Verification

Every diagnostic script runs directly with Node.js (zero `npm install` required) and supports `--json`, `--strict`, `--schema`, and `--cwd <dir>`:

```bash
node --check skills/aws/scripts/check-aws.mjs
node skills/aws/scripts/check-aws.mjs --json --cwd .
node skills/aws/scripts/check-aws.mjs --schema --cwd .
```

## License

MIT — Copyright (c) Field Ehear. See [LICENSE](./LICENSE).
