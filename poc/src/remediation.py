from typing import List


def dry_run_actions() -> List[str]:
    return [
        "Deactivated newly created access credentials for suspicious user.",
        "Revoked active sessions for the suspicious IAM principal.",
        "Generated incident notification for account owner follow-up.",
    ]


def benign_observation_actions() -> List[str]:
    return [
        "Retained CloudTrail events for audit and correlation (no credential revocation).",
        "Validated MFA console session and consistent source IP across follow-on IAM API calls.",
        "Left accounts and roles unchanged — observation-only triage for expected change workflow.",
    ]
