
import json
from pathlib import Path


class PlanError(Exception):
    """Raised when a Terraform plan is invalid or unsupported."""


MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB
SUPPORTED_MAJOR_VERSION = "1"


def load_plan(path) -> dict:
    """
    Load and validate a Terraform plan JSON file.

    Raises:
        PlanError: If the file is missing, unreadable, oversized,
                   invalid JSON, or has an unsupported structure/version.
    """
    plan_path = Path(path)

    # 1. Check that the file exists and is a regular file.
    try:
        if not plan_path.is_file():
            raise PlanError(f"Plan file does not exist: {plan_path}")

        # 2. Reject files larger than 10 MB.
        if plan_path.stat().st_size > MAX_FILE_SIZE:
            raise PlanError("Plan file exceeds the 10 MB size limit.")

        # 3. Read the file.
        content = plan_path.read_text(encoding="utf-8")

    except PlanError:
        raise
    except (OSError, UnicodeError) as exc:
        raise PlanError(f"Unable to read plan file: {exc}") from exc

    # 4. Parse JSON.
    try:
        plan = json.loads(content)
    except json.JSONDecodeError as exc:
        raise PlanError(f"Invalid JSON in plan file: {exc}") from exc

    # 5. Validate the top-level structure.
    if not isinstance(plan, dict):
        raise PlanError("Terraform plan must be a JSON object.")

    # 6. Validate format_version.
    format_version = plan.get("format_version")

    if not isinstance(format_version, str):
        raise PlanError("Missing or invalid format_version.")

    version_parts = format_version.split(".")

    if len(version_parts) < 2 or not all(
        part.isdigit() for part in version_parts
    ):
        raise PlanError(
            f"Invalid Terraform plan format version: {format_version}"
        )

    if version_parts[0] != SUPPORTED_MAJOR_VERSION:
        raise PlanError(
            f"Unsupported Terraform plan major version: {format_version}"
        )

    # 7. Validate resource_changes.
    resource_changes = plan.get("resource_changes")

    if not isinstance(resource_changes, list):
        raise PlanError(
            "Terraform plan must contain a resource_changes list."
        )

    # Return only after every validation succeeds.
    return plan
