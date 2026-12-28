# Change Risk Scan · 变更风险扫描

QwenPaw 插件（Plugin Track · tool）：输入一份 unified diff，输出结构化的变更风险清单与风险评分。

- 插件页：https://platform.agentscope.io/plugins/change-risk-scan
- 纯确定性：不调用模型、不联网，同一输入必得同一输出
- 只依赖 Python 标准库 + QwenPaw 公共 SDK（tools、logging）
- 许可：Apache-2.0

## 工具

`change_risk_scan`

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| diff | string | 是 | unified diff 文本（git diff 输出） |
| max_findings | integer | 否 | 最多返回条数，默认 200 |

输出 JSON（schema `change-risk-scan/1`）：`summary`（文件数、新增行数、按严重度计数、风险分 0–100、风险等级）+ `findings`（规则、严重度、文件、行号、片段、说明）。

## 规则

内容规则（按新增行）：secret、private-key、dangerous-call、sql-destructive、todo、hardcoded-endpoint。
路径规则（按文件）：auth-change、infra-config、dependency、db-migration、test-touched。
规模规则：large-files（>20 个文件）、large-diff（>800 新增行）。

评分：high 15 / medium 6 / low 2，封顶 100；>=45 或 high>=2 判 high，>=15 或 high>=1 或 medium>=2 判 medium，否则 low。

## 三个可复现案例

| 案例 | 输入 | 实际结果 |
| --- | --- | --- |
| `cases/case1_low_risk.diff` | 文档 + 新增纯函数模块 | files=2, added=12, findings=0, level=low |
| `cases/case2_high_risk.diff` | 硬编码凭据 + eval + DROP TABLE + 认证/迁移/测试/依赖改动 | files=4, added=10, findings=10, level=high, score=100 |
| `cases/case3_boundary.diff` | 只有删除行 + 二进制文件 | added=0, findings=0, level=low |

每个案例的实际输出见 `cases/case*_actual.json`（由 `cases/run_cases.py` 通过 PluginTestHost 真实调用工具生成）。

## 本地验证

```sh
python -m venv .venv
.venv/Scripts/pip install qwenpaw          # Windows；macOS/Linux 用 .venv/bin/pip
.venv/Scripts/python -m qwenpaw.plugins.check .
.venv/Scripts/python -m qwenpaw.plugins.check . --runtime
PYTHONPATH=src python -m unittest discover -s tests -v   # 或直接 python -m unittest discover -s tests -v
PYTHONUTF8=1 .venv/Scripts/python cases/run_cases.py
```

## 目录

```
plugin.json   插件清单（id=change-risk-scan, version=1.0.0, type=tool）
main.py       QwenPaw 公共 SDK 入口，注册 change_risk_scan 工具
core.py       规则引擎（纯标准库）
cases/        三个可复现案例（diff + 实际输出 JSON + 复现脚本）
tests/        5 项确定性测试
```
