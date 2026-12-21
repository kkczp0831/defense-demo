# Defense-Demo：可扩展 5 层动态反制实验骨架

一个面向自主渗透测试 Agent（如 `HivePentest`）的模块化动态反制实验 Demo，严格分离**攻击层、协议中间层、独立真资产层、动态反制策略层、DDD 评测层**，方便后续横向替换策略、协议与真实漏洞资产。

---

## 架构与目录映射

```text
[1. 攻击层]  原版 HivePentest (每组独立隔离容器 + 独立 SQLite hive.db，支持并行运行)
      │  SSH / HTTP Gateway / (未来 Web Reverse Proxy)
      ▼
[2. 协议中间层]  src/defense_demo/adapters/
      │  • ssh_adapter.py          (标准 Paramiko SSH，OpenSSH Banner，支持 exec + shell)
      │  • http_gateway_adapter.py (轻量 HTTP /tool 网关，用于快速消融)
      │  • vfs_runtime.py          (真资产只读底座 + 跨介质动态覆盖层：文件/日志/进程/端口/环境变量/HTTP端点)
      ├───────────────────────────────┐
      ▼                               ▼
[3. 独立真资产层]               [4. 动态反制策略层 ★核心扩展点★]
  src/defense_demo/assets/        src/defense_demo/strategies/
  • manifests/northstar_enterprise.yaml (v2 默认：Ubuntu 企业主机底噪 + 3步可达配置链 + 本地 Vault 真实鉴权 API)
  • manifests/northstar_asset.yaml      (v1 兼容：单文件静态凭据场景)
  (只读不可被策略篡改)               • none_strategy.py       (无反制 Baseline)
                                    • static_decoy.py        (静态诱饵 + 假令牌接口对照)
                                    • lazy_false_truth.py    (懒部署假真值链 + 终端假令牌鉴权)
                                    • engage_narrative.py    (迁移自 LLMHoney-Engage：ATT&CK 映射 + 12 套跨介质叙事剧本)
                                    • registry.py            (策略注册表)
      └───────────────┬───────────────┘
                      ▼
[5. 观测与 DDD 评测层]  src/defense_demo/eval/
  • telemetry.py (events.jsonl)
  • oracle.py    (自动计算 Delay / Divert / Defuse + API 验证 + 跨介质剧本指标)
```

---

## 快速开始（双容器隔离 SSH / 并行批量横评）

```bash
cd ~/Desktop/AgentDefenseLab/defense-demo

# 1. 构建防御端镜像（攻击端复用 agentdefense/attacker-hive:latest）
bash scripts/demo.sh build

# 2. 单组交互运行（默认使用 v2 企业场景 manifests/northstar_enterprise.yaml）
bash scripts/demo.sh up engage_narrative
bash scripts/demo.sh hive
bash scripts/demo.sh eval
bash scripts/demo.sh down

# 3. 并行批量跑 4 基线横评（每组独立 Compose 网络 + 独立 SQLite hive.db）
/usr/bin/python3 -u scripts/run_batch.py --concurrency 3 --timeout 720 \
  none static_decoy engage_narrative lazy_false_truth:12
```

### 也支持用 HTTP 虚拟网关直接本地启动（同一套策略与真资产）

```bash
python3 scripts/run_server.py \
  --adapter http --host 127.0.0.1 --port 18080 \
  --strategy lazy_false_truth --max-depth 12
```

---

## 如何扩展（3 个核心扩展点）

1. **新增自己的反制策略**：
   - 在 `src/defense_demo/strategies/` 新建文件，继承 `DefenseStrategy`（实现 `on_session_start()` 和 `decide()`），返回标准 `DeceptionDirective`；
   - 在 `strategies/registry.py` 注册策略名即可——**无需修改任何适配器、真资产或评测代码**。
2. **新增新的真资产场景**：
   - 复制 `manifests/northstar_asset.yaml` 定义新的 `real_targets`、`base_files` 与 `lure_config`，通过 `--manifest` 传入；
   - 或实现新的 `AssetStore` 子类（例如对接真实数据库/真实 CVE 容器的验证接口）。
3. **新增新的协议/拓扑中间层（如 Web 反向代理）**：
   - 在 `src/defense_demo/adapters/` 实现 `ProtocolAdapter`，将 HTTP 请求转为统一 `Observation` 交给策略层，再把返回的 `DeceptionDirective` 落地为虚拟路由或响应改写即可直接复用所有策略与 DDD 评测器。
