# 调用方日志存档脚本（非网关 MCP 工具）

本目录是**支持侧 / 调用方**工具，不是网关的一部分：

- 不被常驻网关服务 `import`
- 不新增 MCP 工具
- 不改 `logs-history` 返回格式
- 不改冻结规格 0.4.8，不改第 6.1 / 9.2 节
- 只调用已登记只读操作（`logs-history`、`status-history`），**不**调用 `request_control`

目标：完整日志只落到文件；模型默认只读短摘录 `extract.txt`，降低上下文消耗。  
下载 zip / 文件体积是流量与存储，不是模型 token；token 只在正文进入模型上下文时产生。

## L1：调用方约定（不是网关强制）

冻结规格第 10.3 节仍允许经 MCP（含转接）调用 `read_device` → `logs-history`，并返回 `text` 正文。  
网关**没有**、也**不应**屏蔽该调用。

本流程的约定是：

1. 支持侧用本脚本经 `gateway.mcp_forward` 取回后落盘；
2. 对话 / stdout **只回报存档路径与 `extract.txt`**；
3. 默认不要让模型把 `logs-history` 全文或 `process.log` 整文件读进上下文。

若模型仍直接调用 `logs-history`，那是调用方未遵守约定，不是网关缺陷。

## L2：`status-history.json` 精简保留规则

禁止静默丢诊断字段。规则如下（脚本与测试已锁住）：

1. **只按半开时间窗过滤点**：保留  
   `since_utc_ms <= collected_at * 1000 < until_utc_ms`  
   （`collected_at` 为网关返回的 Unix 秒）。
2. **每个保留点的全部键原样保留**，包括 `collected_at` 与整个 `snapshot`（snapshot 内键一个都不删）。  
   可**额外**写入显示键 `collected_at_asia_shanghai`，不得替换原字段。
3. **顶层必须保留网关元数据**：`operation_id`、`downsampled`、`total_points`、`returned_points`、`truncated`。
4. 另写存档侧字段：`filter_since_utc_ms`、`filter_until_utc_ms`、`points_kept`、`source_truncated`、`source_downsampled`、`complete`。  
   若源结果 `truncated=true`，则 `complete=false`，并写 `completeness_note`，**不得装成完整历史**。

## 半开窗口与时区

- 日志窗口为 UTC 毫秒半开区间 `[since_utc, until_utc)`。
- 事件前后各约 1 分钟：`since = event - 60s`，`until = event + 60s`（不包含 until）。
- `process.log` / `observer.log` **保留网关返回的行首 UTC**，不得改写。
- `extract.txt` 仅做 Asia/Shanghai 显示换算。

## 输出目录约束

`--output-dir` 必须是：

- 绝对路径（相对路径直接拒绝）；
- 位于 Agent 工作区与本仓库之外；
- **不得**落在网关 `data_dir`（审计链）之内。

存档与 `data_dir` 独立。单时间窗一份文件：`process.log`、可选 `observer.log`、`status-history.json`、`extract.txt`、`README.md`、`manifest.json`。  
**不**写 `raw/` 副本，**不**同时写两个几乎相同的时间窗。

## 翻页与限流

- 处理 `truncated` / `next_until_utc`，向前翻页直到 `truncated=false`、无法续查、或达到 `--max-pages`。
- 翻页与其它 SSH 读一样计入设备的 `ssh_reads_per_minute`；遇 `rate_limited` / `busy` 时等待重试并记入 manifest，**不绕过**限流。
- 半包不得标 `complete=true`。

## 默认取哪些日志

| 文件 | 默认 | 说明 |
|---|---|---|
| `process.log` | 是 | 主过程日志 |
| `status-history.json` | 是 | 窗口内状态点 |
| `observer.log` | 否 | `--include-observer`；查服务重启或 process 缺段时再取 |
| `extract.txt` | 是 | 模式切换 / CLI / 中止 / 恢复 + `profile_trace` 一行摘要 |

## 如何调用

在仓库虚拟环境中（需本机常驻网关已运行）：

```bash
cd /path/to/device-ops-gateway
.venv/bin/python -m scripts.archive_device_logs \
  --device m8-factory-second-floor \
  --config-dir /绝对路径/config \
  --workspace-root /绝对路径/agent工作区 \
  --output-dir /绝对路径/工作区外的存档目录 \
  --event-local '2026-12-07T16:12:34' \
  --margin-seconds 60
```

也可用 `--since-utc-ms` / `--until-utc-ms`，或 `--event-utc-ms`。

stdout 示例：

```text
archive_dir=/.../存档目录
complete=true
--- extract.txt ---
...
```

退出码：`0` 完整；`3` 已落盘但不完整；`2` 参数/路径错误；`1` 转接或其它失败。

## 反面教材

`/workspace/m8-factory-second-floor-logs-20261207-1609-1615/fetch_logs.py` 曾同时写双时间窗与 `raw/` 副本，导致同一内容多份。本脚本刻意不采用该打包方式。

## 测试

```bash
.venv/bin/pytest tests/test_log_archive_script.py --tb=short
```

测试只用临时目录与假数据，不接真机、不读真实密钥。
