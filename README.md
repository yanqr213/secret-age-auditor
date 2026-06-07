# Secret Age Auditor

Secret Age Auditor 是一个本地运行、零运行时依赖的密钥年龄与轮换审计 CLI。它只读取密钥元数据，不读取、不保存、不输出真实 secret 值，适合 DevOps、安全工程师和小团队定期检查 API key、证书、SSH key、Webhook token 等凭据是否过期、即将过期、超过轮换 SLA、缺少 owner，或进入轮换窗口。

## 能做什么

- 读取 JSON 清单，也支持一个小型 YAML-like 子集。
- 校验清单结构和字段类型。
- 审计 `expired`、`expiring`、`stale`、`no-owner`、`rotation window open`。
- 根据 `created_on` 或 `last_rotated_on` 计算轮换 SLA。
- 生成 Markdown 报告、JSON 报告和日历提醒 CSV。
- 用退出码配合 CI、cron、pre-release checklist 或安全例会。
- 完全基于 Python 标准库，运行时零第三方依赖。

## 安全边界

这个项目只处理元数据。清单中不要写入真实密钥值、token、密码、私钥或证书私钥。解析器会拒绝常见敏感字段：`value`、`secret`、`token`、`private_key`、`password`。

推荐记录这些字段：

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `id` | 是 | 稳定唯一 ID |
| `name` | 否 | 可读名称，默认使用 `id` |
| `kind` | 是 | 类型，例如 `api_key`、`certificate`、`ssh_key` |
| `created_on` | 是 | 创建日期，格式 `YYYY-MM-DD` |
| `last_rotated_on` | 否 | 最近轮换日期，存在时优先用于计算年龄 |
| `expires_on` | 否 | 过期日期 |
| `rotation_sla_days` | 是 | 轮换 SLA 天数 |
| `rotation_window_days` | 否 | 到期前多少天打开轮换窗口，默认 14 |
| `owner` | 否 | 负责人或团队邮箱 |
| `system` | 否 | 所属系统 |
| `risk` | 否 | `info`、`low`、`medium`、`high`、`critical`，默认 `medium` |
| `tags` | 否 | 字符串列表 |
| `metadata` | 否 | 额外非敏感元数据对象 |

## 安装

开发安装：

```bash
python -m pip install -e .
```

也可以直接从源码运行：

```bash
python -m secret_age_auditor --help
```

## 快速开始

验证示例清单：

```bash
secret-age-auditor validate examples/secrets.json
```

运行审计并输出 Markdown：

```bash
secret-age-auditor audit examples/secrets.json --today 2026-06-07
```

输出 JSON：

```bash
secret-age-auditor audit examples/secrets.json --format json --today 2026-06-07
```

生成报告文件：

```bash
secret-age-auditor report examples/secrets.json --format markdown --output reports/audit.md
secret-age-auditor report examples/secrets.json --format json --output reports/audit.json
```

生成日历提醒 CSV：

```bash
secret-age-auditor calendar examples/secrets.json --today 2026-06-07 --output reports/rotation-calendar.csv
```

## 子命令

### `validate`

只验证清单，不执行规则。

```bash
secret-age-auditor validate examples/secrets.json
```

成功退出码为 `0`。清单格式错误退出码为 `65`。

### `audit`

执行规则并把结果写到标准输出。

```bash
secret-age-auditor audit examples/secrets.json --format markdown
secret-age-auditor audit examples/secrets.json --format json
```

常用参数：

- `--today YYYY-MM-DD`：固定审计日期，便于 CI 和测试复现。
- `--expiring-days N`：将 N 天内过期的密钥标为 `EXPIRING`，默认 30。

### `report`

执行审计并生成 Markdown 或 JSON 报告，可写入文件。

```bash
secret-age-auditor report examples/secrets.json --format markdown -o reports/audit.md
```

### `calendar`

输出 CSV，可导入 Google Calendar、Outlook 或工单系统。CSV 包含轮换窗口打开日期、轮换截止日期，以及带到期日的 findings。

```bash
secret-age-auditor calendar examples/secrets.json -o reports/rotation-calendar.csv
```

## 规则说明

| Finding code | 触发条件 | 严重性 |
| --- | --- | --- |
| `EXPIRED` | `expires_on` 早于审计日期 | `critical` |
| `EXPIRING` | `expires_on` 在 `--expiring-days` 内 | 至少 `high`，高风险资产可升级 |
| `STALE` | `created_on` 或 `last_rotated_on` 加 `rotation_sla_days` 早于审计日期 | 至少 `high`，高风险资产可升级 |
| `NO_OWNER` | `owner` 为空或缺失 | `medium` |
| `ROTATION_WINDOW_OPEN` | 进入 `rotation_window_days` 定义的轮换窗口 | `low` |

轮换截止日期计算方式：

```text
(last_rotated_on if present else created_on) + rotation_sla_days
```

轮换窗口打开日期：

```text
rotation_due - rotation_window_days
```

## 退出码

| 退出码 | 含义 |
| --- | --- |
| `0` | 成功且没有 finding，或 `calendar` 成功生成 |
| `1` | 存在低/中等级 finding |
| `2` | 存在高/严重 finding |
| `64` | 命令参数或 I/O 错误 |
| `65` | 清单解析或校验错误 |

## 清单示例

```json
{
  "secrets": [
    {
      "id": "prod-stripe-api-key",
      "name": "Stripe production API key",
      "kind": "api_key",
      "created_on": "2025-01-10",
      "last_rotated_on": "2025-08-15",
      "expires_on": "2026-07-01",
      "rotation_sla_days": 180,
      "rotation_window_days": 21,
      "owner": "payments@example.com",
      "system": "payments",
      "risk": "high",
      "tags": ["production", "pci"]
    }
  ]
}
```

## 本地测试

```bash
python -m unittest discover -s tests
```

CI 使用 GitHub Actions 在 Python 3.10、3.11、3.12 上运行同样的测试。仓库包含工作流文件，但不会自动发布到 GitHub。

---

# English

Secret Age Auditor is a local, metadata-only CLI for auditing secret age, expiration dates, ownership, and rotation SLAs. It is designed for DevOps teams, security engineers, and small teams that need simple evidence for key rotation hygiene without storing real secret values.

## Features

- JSON manifests and a small YAML-like subset.
- `validate`, `audit`, `report`, and `calendar` subcommands.
- Findings for expired, expiring, stale, no-owner, and open rotation windows.
- Markdown, JSON, and calendar CSV output.
- Deterministic `--today` option for CI and repeatable reports.
- Python standard library only.

## Safety model

Do not put real API keys, passwords, tokens, private keys, or certificate private material in manifests. This tool is intentionally built for metadata only and rejects common sensitive fields such as `value`, `secret`, `token`, `private_key`, and `password`.

## Usage

```bash
python -m pip install -e .
secret-age-auditor validate examples/secrets.json
secret-age-auditor audit examples/secrets.json --today 2026-06-07
secret-age-auditor report examples/secrets.json --format json --output reports/audit.json
secret-age-auditor calendar examples/secrets.json --output reports/rotation-calendar.csv
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success with no findings, or successful calendar generation |
| `1` | Low or medium findings exist |
| `2` | High or critical findings exist |
| `64` | Usage or I/O error |
| `65` | Manifest parse or validation error |
