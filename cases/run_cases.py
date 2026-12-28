# -*- coding: utf-8 -*-
"""用 QwenPaw 的 PluginTestHost 真实加载插件并调用工具，产出三个案例的实际结果。

运行（项目根目录）：
    PYTHONUTF8=1 .venv/Scripts/python.exe cases/run_cases.py

输出：cases/case{1,2,3}_actual.json
"""

from __future__ import annotations

import asyncio
import json
import pathlib
import sys
import tempfile

from qwenpaw.plugins.testing import PluginTestHost

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
PLUGIN_DIR = ROOT / "change-risk-scan"

CASES = [
    ("case1_low_risk", "常规低风险变更：文档新增一节 + 新增一个纯函数格式化模块"),
    ("case2_high_risk", "高风险变更：硬编码凭据 + eval + DROP TABLE + 认证/迁移/测试/依赖改动"),
    ("case3_boundary", "边界输入：只有删除行 + 二进制文件变更"),
]


def result_text(result) -> str:
    for attr in ("text",):
        value = getattr(result, attr, None)
        if isinstance(value, str) and value:
            return value
    content = getattr(result, "content", None) or ()
    parts = []
    for block in content:
        text = getattr(block, "text", None)
        if isinstance(text, str):
            parts.append(text)
    if parts:
        return "\n".join(parts)
    return str(result)


async def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        async with PluginTestHost(pathlib.Path(tmp)) as host:
            installed = await host.install(PLUGIN_DIR)
            print(f"installed: {installed}")

            for name, desc in CASES:
                diff_path = HERE / f"{name}.diff"
                diff_text = diff_path.read_text(encoding="utf-8")
                result = await host.call_tool("change_risk_scan", {"diff": diff_text})
                text = result_text(result)
                payload = json.loads(text)
                out_path = HERE / f"{name}_actual.json"
                out_path.write_text(
                    json.dumps(
                        {
                            "case": name,
                            "description": desc,
                            "input_file": f"cases/{name}.diff",
                            "tool": "change_risk_scan",
                            "arguments": {"diff": f"<contents of cases/{name}.diff>", "max_findings": 200},
                            "actual_result": payload,
                        },
                        ensure_ascii=False,
                        indent=2,
                        sort_keys=True,
                    )
                    + "\n",
                    encoding="utf-8",
                )
                s = payload["summary"]
                print(f"{name}: files={s['files_changed']} added={s['added_lines']} "
                      f"findings={s['findings']} level={s['risk_level']} score={s['risk_score']}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
