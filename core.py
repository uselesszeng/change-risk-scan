"""变更风险扫描核心：纯标准库、确定性、离线可跑。

输入 unified diff 文本，输出结构化风险清单与风险评分。
设计原则：
- 同一输入必得同一输出（无随机、无时间、无网络）
- 规则显式、可审计、可在测试中断言
- 只做"定位与分级"，不做判断性结论（不调用任何模型）
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, asdict
from typing import List, Optional

SEVERITY_WEIGHT = {"high": 15, "medium": 6, "low": 2}
LEVEL_ORDER = ["low", "medium", "high"]


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    pattern: str
    message: str
    path_hint: Optional[str] = None  # 仅当文件路径匹配时生效（按文件记一条）


CONTENT_RULES: List[Rule] = [
    Rule("secret", "high", "疑似凭据/密钥",
         r"(api[_-]?key|secret|passwd|password|token|private[_-]?key)\s*[:=]\s*['\"][^'\"]{8,}",
         "新增行中出现疑似硬编码凭据"),
    Rule("private-key", "high", "私钥文件内容",
         r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
         "新增行中出现私钥内容"),
    Rule("dangerous-call", "high", "危险调用",
         r"(\beval\s*\(|\bexec\s*\(|os\.system\s*\(|shell\s*=\s*True|rm\s+-rf\s+/|chmod\s+777)",
         "新增行中出现危险调用或破坏性命令"),
    Rule("sql-destructive", "high", "破坏性 SQL",
         r"(\bDROP\s+TABLE\b|\bDROP\s+DATABASE\b|\bTRUNCATE\s+TABLE\b|\bDELETE\s+FROM\s+\w+\s*;|\bALTER\s+TABLE\s+\w+\s+DROP\b)",
         "新增行中出现破坏性 SQL"),
    Rule("todo", "low", "新增 TODO/FIXME/HACK",
         r"\b(TODO|FIXME|HACK|XXX)\b",
         "新增行中留下未完成标记"),
    Rule("hardcoded-endpoint", "low", "硬编码地址",
         r"(https?://\d{1,3}(\.\d{1,3}){3}|https?://localhost|\b\d{1,3}(\.\d{1,3}){3}\b)",
         "新增行中出现硬编码 IP 或本地地址"),
]

PATH_RULES: List[Rule] = [
    Rule("auth-change", "medium", "认证/权限相关改动", r".",
         "改动涉及认证或权限逻辑",
         path_hint=r"(auth|login|session|permission|role|acl|security)"),
    Rule("infra-config", "medium", "基础设施/配置改动", r".",
         "改动涉及部署或基础设施配置",
         path_hint=r"(\.env|Dockerfile|docker-compose|\.github/|\.cnb\.yml|k8s|helm|nginx|\.tf$|terraform)"),
    Rule("dependency", "medium", "依赖变更", r".",
         "改动涉及依赖声明",
         path_hint=r"(requirements.*\.txt|package\.json|pyproject\.toml|go\.mod|pom\.xml|Cargo\.toml)"),
    Rule("db-migration", "medium", "数据库迁移", r".",
         "改动涉及数据库迁移",
         path_hint=r"(migrations?/|alembic/|flyway/|liquibase)"),
    Rule("test-touched", "medium", "测试文件被改动", r".",
         "改动涉及测试文件，需确认覆盖未回退",
         path_hint=r"(tests?/|_test\.|\.spec\.|__tests__/)"),
]

_CONTENT = [(r, re.compile(r.pattern, re.IGNORECASE)) for r in CONTENT_RULES]
_PATHS = [(r, re.compile(r.path_hint, re.IGNORECASE)) for r in PATH_RULES]

FILE_HEADER = re.compile(r"^\+\+\+ b/(.+)$")
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    file: str
    line: int
    snippet: str
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


def parse_added_lines(diff_text: str) -> List[tuple]:
    """返回 [(file, new_line_no, text)]，只含新增行（不含 +++ 头）。"""
    out = []
    path = ""
    line_no = 0
    for raw in diff_text.splitlines():
        m = FILE_HEADER.match(raw)
        if m:
            path = m.group(1).strip()
            continue
        if raw.startswith("--- "):
            continue
        h = HUNK.match(raw)
        if h:
            line_no = int(h.group(1))
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            out.append((path, line_no, raw[1:]))
            line_no += 1
        elif raw.startswith(" "):
            line_no += 1
    return out


def scan(diff_text: str, max_findings: int = 500) -> dict:
    added = parse_added_lines(diff_text)
    findings: List[Finding] = []
    files = sorted({p for p, _, _ in added if p})
    first_line = {}
    for path, ln, _ in added:
        first_line.setdefault(path, ln)

    for path, line_no, text in added:
        for rule, rx in _CONTENT:
            if rx.search(text):
                findings.append(Finding(rule.id, rule.severity, rule.title, path, line_no,
                                        text.strip()[:160], rule.message))

    for rule, rx in _PATHS:
        for path in files:
            if rx.search(path):
                findings.append(Finding(rule.id, rule.severity, rule.title, path,
                                        first_line.get(path, 0), path, rule.message))

    if len(files) > 20:
        findings.append(Finding("large-files", "medium", "改动文件过多", "-", 0,
                                f"{len(files)} files", "单次改动涉及文件数超过 20"))
    if len(added) > 800:
        findings.append(Finding("large-diff", "medium", "新增行过多", "-", 0,
                                f"{len(added)} lines", "单次新增行数超过 800"))

    findings.sort(key=lambda f: (-LEVEL_ORDER.index(f.severity), f.file, f.line, f.rule))
    truncated = len(findings) > max_findings
    findings = findings[:max_findings]

    counts = {lvl: sum(1 for f in findings if f.severity == lvl) for lvl in LEVEL_ORDER}
    score = min(100, sum(SEVERITY_WEIGHT[f.severity] for f in findings))
    if score >= 45 or counts["high"] >= 2:
        level = "high"
    elif score >= 15 or counts["high"] >= 1 or counts["medium"] >= 2:
        level = "medium"
    else:
        level = "low"

    return {
        "schema": "change-risk-scan/1",
        "summary": {
            "files_changed": len(files),
            "added_lines": len(added),
            "findings": len(findings),
            "by_severity": counts,
            "risk_score": score,
            "risk_level": level,
            "truncated": truncated,
        },
        "findings": [f.to_dict() for f in findings],
    }


def scan_file(path: str, **kw) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return scan(fh.read(), **kw)


def to_json(result: dict) -> str:
    return json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True)
