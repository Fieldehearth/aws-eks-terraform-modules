# Aws Eks Terraform Modules

[![Skills Registry](https://img.shields.io/badge/Skills_Registry-Fieldehearth%2Faws-eks-terraform-modules-0A66C2?logo=github)](https://skills.sh/Fieldehearth/aws-eks-terraform-modules)
[![Agent Skills Spec](https://img.shields.io/badge/Agent_Skills-v1.12-blue)](https://skills.sh/Fieldehearth/aws-eks-terraform-modules)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Agents](https://img.shields.io/badge/Agents-Claude_Code_%7C_Cursor_%7C_Codex_%7C_Windsurf-6E56CF)](https://skills.sh/Fieldehearth/aws-eks-terraform-modules)

Production-ready AI coding agent skills for **Aws Eks Terraform Modules** (`aws`, `terraform`, `kubernetes`, `docker`, `ci-cd-pipeline`, `security`, `azure`), featuring deterministic workspace baseline diagnostics, architecture boundary rules, and pre-release verification checklists.

## Quick Install & Baseline Verification

Install and verify workspace baseline in one command with the [`skills`](https://www.npmjs.com/package/skills) CLI:

```bash
npx -y skills add Fieldehearth/aws-eks-terraform-modules@aws -y && node .agents/skills/aws/scripts/check-aws.mjs --json
```

Or install the complete repository pack and run diagnostics:

```bash
npx -y skills add Fieldehearth/aws-eks-terraform-modules -y && node .agents/skills/aws/scripts/check-aws.mjs --json
npx -y skills add Fieldehearth/aws-eks-terraform-modules --skill aws --skill terraform -y && node .agents/skills/aws/scripts/check-aws.mjs --json
```

## Included Skills (7)

| # | Skill | Domain | Diagnostic Script | Install Command | Summary |
| ---: | :--- | :--- | :--- | :--- | :--- |
| 1 | **[`aws`](./skills/aws/SKILL.md)** | Cloud Platforms | [`check-aws.mjs`](./skills/aws/scripts/check-aws.mjs) | `npx -y skills add Fieldehearth/aws-eks-terraform-modules@aws -y && node .agents/skills/aws/scripts/check-aws.mjs --json` | Production Amazon Web Services workload architecture combining separated ECS task/execution IAM roles, deployment c... |
| 2 | **[`terraform`](./skills/terraform/SKILL.md)** | Infrastructure as Code | [`check-terraform.mjs`](./skills/terraform/scripts/check-terraform.mjs) | `npx -y skills add Fieldehearth/aws-eks-terraform-modules@terraform -y && node .agents/skills/terraform/scripts/check-terraform.mjs --json` | Production Terraform Infrastructure-as-Code engineering enforcing pinned providers, encrypted locked remote state, ... |
| 3 | **[`kubernetes`](./skills/kubernetes/SKILL.md)** | Containers & Orchestration | [`check-kubernetes.mjs`](./skills/kubernetes/scripts/check-kubernetes.mjs) | `npx -y skills add Fieldehearth/aws-eks-terraform-modules@kubernetes -y && node .agents/skills/kubernetes/scripts/check-kubernetes.mjs --json` | Production Kubernetes workload engineering enforcing Restricted Pod Security Standards, immutable image digests, to... |
| 4 | **[`docker`](./skills/docker/SKILL.md)** | Containers & Orchestration | [`check-docker.mjs`](./skills/docker/scripts/check-docker.mjs) | `npx -y skills add Fieldehearth/aws-eks-terraform-modules@docker -y && node .agents/skills/docker/scripts/check-docker.mjs --json` | Production container image engineering using BuildKit multi-stage Dockerfiles, digest-pinned base images, determini... |
| 5 | **[`ci-cd-pipeline`](./skills/ci-cd-pipeline/SKILL.md)** | CI CD Automation | [`check-ci-cd-pipeline.mjs`](./skills/ci-cd-pipeline/scripts/check-ci-cd-pipeline.mjs) | `npx -y skills add Fieldehearth/aws-eks-terraform-modules@ci-cd-pipeline -y && node .agents/skills/ci-cd-pipeline/scripts/check-ci-cd-pipeline.mjs --json` | Production CI/CD pipeline design in GitHub Actions enforcing commit-SHA pinned actions, least-privilege permissions... |
| 6 | **[`security`](./skills/security/SKILL.md)** | Auth Identity And Security | [`check-security.mjs`](./skills/security/scripts/check-security.mjs) | `npx -y skills add Fieldehearth/aws-eks-terraform-modules@security -y && node .agents/skills/security/scripts/check-security.mjs --json` | Production application security engineering covering constant-time HMAC webhook verification with replay windows, n... |
| 7 | **[`azure`](./skills/azure/SKILL.md)** | Cloud Platforms | [`check-azure.mjs`](./skills/azure/scripts/check-azure.mjs) | `npx -y skills add Fieldehearth/aws-eks-terraform-modules@azure -y && node .agents/skills/azure/scripts/check-azure.mjs --json` | Production Microsoft Azure infrastructure engineering using modular Bicep templates, user-assigned Managed Identiti... |

## Workspace Diagnostics

Each skill includes a read-only Node.js ESM workspace inspector under `skills/<slug>/scripts/check-<slug>.mjs` supporting `--json`, `--strict`, `--schema`, and `--cwd <dir>`:

```bash
node skills/aws/scripts/check-aws.mjs --json
node skills/aws/scripts/check-aws.mjs --schema
```

## License

MIT License — see [LICENSE](./LICENSE) for details.
