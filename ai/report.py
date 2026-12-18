import json
from datetime import datetime, timezone

def build_markdown_report(findings: list, target: str = "unknown") -> str:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [f"# Security Observation Report: {target}", f"_Generated: {ts}_", ""]
    if not findings:
        lines.append("No high-confidence anomalies detected.")
        return "\n".join(lines)
    for idx, item in enumerate(findings, 1):
        sev = item.get("severity", "INFO") if isinstance(item, dict) else "INFO"
        msg = item.get("summary", str(item)) if isinstance(item, dict) else str(item)
        lines.append(f"{idx}. **[{sev}]** {msg}")
    return "\n".join(lines)

def save_report(findings: list, out_path: str = "report.md", target: str = "unknown") -> str:
    md = build_markdown_report(findings, target=target)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(md)
    return out_path
