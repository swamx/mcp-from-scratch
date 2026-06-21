"""Runs scenarios 01-06 in sequence, for a single live-demo command:

    python scenarios/run_all.py
"""
import importlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

SCENARIOS = [
    "01_intent_flow_subversion",
    "02_tool_poisoning_and_shadow_servers",
    "03_command_injection_ssrf",
    "04_privilege_escalation_path_traversal",
    "05_insufficient_authn_and_token_mismanagement",
    "06_context_injection_and_over_sharing",
]


def main():
    for index, module_name in enumerate(SCENARIOS, start=1):
        print(f"\n\n{'#' * 78}\n# SCENARIO {index}/{len(SCENARIOS)}: {module_name}\n{'#' * 78}")
        module = importlib.import_module(module_name)
        module.main()


if __name__ == "__main__":
    main()
