# Agent harness: drives Claude through the SCA audit loop via tool use

import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

# Load .env from repo root before importing anthropic
_env_file = Path(__file__).parent.parent / ".env"
if _env_file.exists():
    for _line in _env_file.read_text().splitlines():
        _line = _line.strip()
        if _line and not _line.startswith("#") and "=" in _line:
            _k, _v = _line.split("=", 1)
            os.environ.setdefault(_k.strip(), _v.strip())

import anthropic

# Ensure repo root is importable
sys.path.insert(0, str(Path(__file__).parent.parent))

import tools as T

# ---------------------------------------------------------------------------
# Tool registry — maps Claude tool names to Python callables
# ---------------------------------------------------------------------------

TOOL_FNS: dict[str, Any] = {
    "load_ascad": T.load_ascad,
    "compute_snr": T.compute_snr,
    "select_poi": T.select_poi,
    "select_mask_poi": T.select_mask_poi,
    "run_cpa": T.run_cpa,
    "run_cpa_2nd": T.run_cpa_2nd,
    "run_template": T.run_template,
    "compute_guessing_entropy": T.compute_guessing_entropy,
}

TOOL_SCHEMAS: list[dict] = [
    {
        "name": "load_ascad",
        "description": "Load the ASCAD HDF5 dataset into the session. Call this first.",
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Filesystem path to the ASCAD .h5 file"},
                "n_profiling": {"type": "integer", "default": 45000, "description": "Profiling traces to load"},
                "n_attack": {"type": "integer", "default": 5000, "description": "Attack traces to load"},
                "target_byte": {"type": "integer", "default": 2, "description": "AES key byte index (0-15)"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "compute_snr",
        "description": "Compute Signal-to-Noise Ratio per sample from profiling traces. Returns snr list, max_snr, peak_sample_index.",
        "input_schema": {
            "type": "object",
            "properties": {
                "n_traces": {"type": "integer", "description": "Limit to first N profiling traces (null = all)"},
            },
        },
    },
    {
        "name": "select_poi",
        "description": "Select Points of Interest from profiling traces. Stores poi_indices in session.",
        "input_schema": {
            "type": "object",
            "properties": {
                "method": {
                    "type": "string",
                    "enum": ["snr", "sost", "ttest"],
                    "description": "POI selection criterion",
                },
                "n_points": {"type": "integer", "default": 20, "description": "Number of POI samples"},
                "n_traces": {"type": "integer", "description": "Limit profiling traces used"},
            },
        },
    },
    {
        "name": "select_mask_poi",
        "description": "Find trace samples that leak the MASK value (not the target). Required before run_cpa_2nd. Returns poi_indices for the mask leakage region.",
        "input_schema": {
            "type": "object",
            "properties": {
                "n_points": {"type": "integer", "default": 10, "description": "Number of mask-leakage POIs to return"},
            },
        },
    },
    {
        "name": "run_cpa_2nd",
        "description": "Second-order CPA. Defeats first-order Boolean masking by combining mask-leakage samples with all 700 target samples via centered product. Call select_mask_poi first to get poi_mask. The tool finds the best target sample automatically — no poi_target needed.",
        "input_schema": {
            "type": "object",
            "properties": {
                "poi_mask": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "description": "Sample indices where the mask leaks (from select_mask_poi)",
                },
                "n_attack": {"type": "integer", "description": "Attack traces to use (null = all)"},
                "target_byte": {"type": "integer", "description": "Override session target byte"},
            },
            "required": ["poi_mask"],
        },
    },
    {
        "name": "run_cpa",
        "description": "First-order Correlation Power Analysis. Returns best_guess, scores[256], max_correlation, top5.",
        "input_schema": {
            "type": "object",
            "properties": {
                "n_attack": {"type": "integer", "description": "Attack traces to use (null = all)"},
                "target_byte": {"type": "integer", "description": "Override session target byte"},
                "leakage_model": {
                    "type": "string",
                    "enum": ["hw_sbox", "id_sbox", "hd"],
                    "default": "hw_sbox",
                },
                "use_poi": {
                    "type": "boolean",
                    "default": True,
                    "description": "Restrict to session POI indices if available",
                },
            },
        },
    },
    {
        "name": "run_template",
        "description": "Multivariate Gaussian template attack. Builds templates from profiling traces, attacks with attack traces.",
        "input_schema": {
            "type": "object",
            "properties": {
                "n_poi": {"type": "integer", "default": 20, "description": "POI count if none in session"},
                "poi_indices": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "description": "Explicit POI indices (overrides session)",
                },
                "n_attack": {"type": "integer", "description": "Attack trace limit"},
                "target_byte": {"type": "integer", "description": "Override session target byte"},
            },
        },
    },
    {
        "name": "compute_guessing_entropy",
        "description": "Compute key rank or full GE curve. Pass scores for single-experiment rank, omit for multi-trace GE curve.",
        "input_schema": {
            "type": "object",
            "properties": {
                "scores": {
                    "type": "array",
                    "items": {"type": "number"},
                    "description": "256 key candidate scores from CPA/template. Omit to run incremental CPA.",
                },
                "true_key": {"type": "integer", "description": "Override session true_key"},
                "n_experiments": {"type": "integer", "default": 100},
                "max_traces": {"type": "integer", "description": "Trace cap for GE curve"},
            },
        },
    },
]

# ---------------------------------------------------------------------------
# Session runner
# ---------------------------------------------------------------------------


def dispatch_tool(name: str, args: dict) -> str:
    # Call the named tool and return a JSON string result
    fn = TOOL_FNS.get(name)
    if fn is None:
        return json.dumps({"error": f"Unknown tool: {name}"})
    try:
        result = fn(**args)
        # Truncate very large lists to avoid bloating context
        result = _truncate_result(result)
        return json.dumps(result)
    except Exception as exc:
        return json.dumps({"error": str(exc), "tool": name})


def _truncate_result(obj: Any, max_list: int = 256) -> Any:
    # Recursively cap lists so JSON output stays manageable
    if isinstance(obj, dict):
        return {k: _truncate_result(v, max_list) for k, v in obj.items()}
    if isinstance(obj, list) and len(obj) > max_list:
        return obj[:max_list]
    return obj


def run_session(h5_path: str, model: str = "claude-sonnet-4-6", target_byte: int = 2) -> None:
    log_dir = Path(__file__).parent.parent / "logs"
    log_dir.mkdir(exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_path = log_dir / f"session_{timestamp}.md"

    system_prompt = (Path(__file__).parent / "system_prompt.md").read_text()

    client = anthropic.Anthropic()
    messages: list[dict] = [
        {
            "role": "user",
            "content": (
                f"The ASCAD dataset is at: {h5_path}\n\n"
                f"Please audit the AES implementation for power side-channel leakage and recover key byte {target_byte}."
            ),
        }
    ]

    log_lines: list[str] = [
        f"# Session {timestamp}",
        f"- Dataset: {h5_path}",
        f"- Model: {model}",
        f"- Target byte: {target_byte}",
        "",
    ]

    def log(section: str, content: str) -> None:
        log_lines.append(f"## {section}\n\n{content}\n")
        log_path.write_text("\n".join(log_lines))

    log("Initial prompt", messages[0]["content"])

    print(f"[session] Starting — log: {log_path}")

    for turn in range(30):  # safety cap
        print(f"[turn {turn}] Calling Claude…")
        response = client.messages.create(
            model=model,
            max_tokens=4096,
            system=system_prompt,
            tools=TOOL_SCHEMAS,
            messages=messages,
        )

        # Collect assistant content
        assistant_content: list[dict] = []
        tool_calls: list[dict] = []

        for block in response.content:
            if block.type == "text":
                assistant_content.append({"type": "text", "text": block.text})
                if block.text.strip():
                    print(f"[assistant] {block.text[:200]}…" if len(block.text) > 200 else f"[assistant] {block.text}")
                    log(f"Turn {turn} — assistant", block.text)
            elif block.type == "tool_use":
                tool_calls.append(block)
                assistant_content.append(
                    {"type": "tool_use", "id": block.id, "name": block.name, "input": block.input}
                )

        messages.append({"role": "assistant", "content": assistant_content})

        if response.stop_reason == "end_turn" and not tool_calls:
            print("[session] Claude finished.")
            break

        if not tool_calls:
            break

        # Execute each tool call
        tool_results: list[dict] = []
        for tc in tool_calls:
            print(f"[tool] {tc.name}({json.dumps(tc.input, default=str)[:120]})")
            result_json = dispatch_tool(tc.name, tc.input)
            result_obj = json.loads(result_json)
            log(
                f"Turn {turn} — tool: {tc.name}",
                f"**Input:** `{json.dumps(tc.input, default=str)}`\n\n**Output:**\n```json\n{json.dumps(result_obj, indent=2)[:2000]}\n```",
            )
            print(f"[result] {result_json[:200]}")
            tool_results.append(
                {"type": "tool_result", "tool_use_id": tc.id, "content": result_json}
            )

        messages.append({"role": "user", "content": tool_results})

    print(f"[session] Log written to {log_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run a side-channel audit agent session")
    parser.add_argument("h5_path", help="Path to ASCAD .h5 file")
    parser.add_argument(
        "--model",
        default="claude-sonnet-4-6",
        help="Claude model ID (default: claude-sonnet-4-6)",
    )
    parser.add_argument(
        "--byte",
        type=int,
        default=2,
        help="Target AES key byte index (default: 2)",
    )
    args = parser.parse_args()
    run_session(h5_path=args.h5_path, model=args.model, target_byte=args.byte)


if __name__ == "__main__":
    main()
