from typing import List


def dry_run_actions() -> List[str]:
    return [
        "Deactivated newly created access credentials for suspicious user.",
        "Revoked active sessions for the suspicious IAM principal.",
        "Generated incident notification for account owner follow-up.",
    ]
