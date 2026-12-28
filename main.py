# -*- coding: utf-8 -*-
"""变更风险扫描插件（QwenPaw 公共 SDK）。

把确定性规则引擎 core.scan 暴露为一个 QwenPaw 工具：
输入 unified diff 文本，输出结构化风险清单与风险评分。
不调用模型、不联网，同一输入必得同一输出。
"""

from __future__ import annotations

import json

from qwenpaw.plugins import PluginContext
from qwenpaw.plugins.tools import ToolContext, ToolResult, ToolSpec

from .core import scan


class Plugin:
    async def scan_change_risk(self, context: ToolContext, arguments: dict) -> ToolResult:
        diff_text = arguments.get("diff") or ""
        max_findings = int(arguments.get("max_findings") or 200)
        result = scan(diff_text, max_findings=max_findings)
        summary = result["summary"]
        context.logger.info(
            "change risk scan completed",
            fields={
                "files_changed": summary["files_changed"],
                "findings": summary["findings"],
                "risk_level": summary["risk_level"],
            },
        )
        return ToolResult.text(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))

    def register(self, context: PluginContext) -> None:
        context.register_tool(
            ToolSpec(
                name="change_risk_scan",
                description=(
                    "扫描 unified diff 文本，输出结构化变更风险清单与风险评分。"
                    "规则显式可审计，纯确定性：不调用模型、不联网，同一输入必得同一输出。"
                ),
                handler=self.scan_change_risk,
                input_schema={
                    "type": "object",
                    "properties": {
                        "diff": {
                            "type": "string",
                            "description": "unified diff 文本（git diff 的输出）",
                        },
                        "max_findings": {
                            "type": "integer",
                            "default": 200,
                            "minimum": 1,
                            "maximum": 2000,
                            "description": "最多返回的发现条数",
                        },
                    },
                    "required": ["diff"],
                    "additionalProperties": False,
                },
                enabled=True,
            )
        )


plugin = Plugin()
