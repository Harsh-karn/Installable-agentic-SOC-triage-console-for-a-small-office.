"""Analyst case workflow mutations with mandatory audit logging in `case_history`."""

from __future__ import annotations

from sqlalchemy.orm import Session

from triage.agent.worker import retry_case_triage
from triage.models import Case, CaseHistory, Comment, User

VERDICTS = ("malicious", "suspicious", "benign")
CASE_STATUSES = ("open", "in_progress", "closed")
CLOSE_REASONS = (
    "true_positive_contained",
    "benign_positive",
    "false_positive",
    "duplicate",
    "escalated_to_client",
)


class CaseWorkflowError(ValueError):
    """Raised when a requested case transition violates workflow rules."""


def _get_case_or_error(session: Session, case_id: int) -> Case:
    case = session.get(Case, case_id)
    if case is None:
        raise CaseWorkflowError(f"Case #{case_id} not found.")
    return case


def assign_case(
    session: Session,
    *,
    case_id: int,
    assignee_id: int | None,
    actor: User,
    reason: str | None = None,
) -> Case:
    case = _get_case_or_error(session, case_id)
    old_assignee = str(case.assignee_id) if case.assignee_id is not None else None
    new_assignee = str(assignee_id) if assignee_id is not None else None

    if assignee_id is not None and session.get(User, assignee_id) is None:
        raise CaseWorkflowError(f"Assignee user #{assignee_id} does not exist.")

    if old_assignee != new_assignee:
        case.assignee_id = assignee_id
        session.add(
            CaseHistory(
                case_id=case.id,
                user_id=actor.id,
                action="assign",
                field="assignee_id",
                old_value=old_assignee,
                new_value=new_assignee,
                reason=reason.strip() if reason else None,
            )
        )

    if assignee_id is not None and case.status == "open":
        case.status = "in_progress"
        session.add(
            CaseHistory(
                case_id=case.id,
                user_id=actor.id,
                action="status_change",
                field="status",
                old_value="open",
                new_value="in_progress",
                reason="Auto-moved to in_progress on assignment",
            )
        )

    session.flush()
    return case


def add_comment(
    session: Session,
    *,
    case_id: int,
    actor: User,
    body: str,
) -> Comment:
    case = _get_case_or_error(session, case_id)
    clean_body = body.strip()
    if not clean_body:
        raise CaseWorkflowError("Comment body cannot be empty.")

    comment = Comment(case_id=case.id, user_id=actor.id, body=clean_body)
    session.add(comment)
    session.flush()

    session.add(
        CaseHistory(
            case_id=case.id,
            user_id=actor.id,
            action="comment",
            field="comment",
            old_value=None,
            new_value=clean_body[:200],
            reason=None,
        )
    )
    session.flush()
    return comment


def accept_agent_verdict(
    session: Session,
    *,
    case_id: int,
    actor: User,
    note: str | None = None,
) -> Case:
    case = _get_case_or_error(session, case_id)
    if case.agent_verdict not in VERDICTS:
        raise CaseWorkflowError(
            f"Cannot accept agent verdict '{case.agent_verdict}'; "
            "retry triage or set an explicit verdict override."
        )

    old_verdict = case.analyst_verdict
    case.analyst_verdict = case.agent_verdict
    if case.status == "open":
        case.status = "in_progress"
        session.add(
            CaseHistory(
                case_id=case.id,
                user_id=actor.id,
                action="status_change",
                field="status",
                old_value="open",
                new_value="in_progress",
                reason="Analyst accepted verdict",
            )
        )

    session.add(
        CaseHistory(
            case_id=case.id,
            user_id=actor.id,
            action="verdict_accept",
            field="analyst_verdict",
            old_value=old_verdict,
            new_value=case.analyst_verdict,
            reason=note.strip() if note and note.strip() else "Accepted agent verdict",
        )
    )
    session.flush()
    return case


def override_verdict(
    session: Session,
    *,
    case_id: int,
    actor: User,
    verdict: str,
    reason: str,
) -> Case:
    case = _get_case_or_error(session, case_id)
    clean_verdict = verdict.strip().lower()
    if clean_verdict not in VERDICTS:
        raise CaseWorkflowError(f"Invalid verdict '{verdict}'. Must be one of {VERDICTS}.")

    clean_reason = reason.strip()
    if not clean_reason:
        raise CaseWorkflowError("A written reason is required when overriding a verdict.")

    old_verdict = case.analyst_verdict
    case.analyst_verdict = clean_verdict
    if case.status == "open":
        case.status = "in_progress"
        session.add(
            CaseHistory(
                case_id=case.id,
                user_id=actor.id,
                action="status_change",
                field="status",
                old_value="open",
                new_value="in_progress",
                reason="Analyst verdict override",
            )
        )

    session.add(
        CaseHistory(
            case_id=case.id,
            user_id=actor.id,
            action="verdict_override",
            field="analyst_verdict",
            old_value=old_verdict,
            new_value=clean_verdict,
            reason=clean_reason,
        )
    )
    session.flush()
    return case


def close_case(
    session: Session,
    *,
    case_id: int,
    actor: User,
    close_reason: str,
    close_note: str,
) -> Case:
    case = _get_case_or_error(session, case_id)
    clean_reason = close_reason.strip()
    if clean_reason not in CLOSE_REASONS:
        raise CaseWorkflowError(
            f"Invalid close reason '{close_reason}'. Must be one of {CLOSE_REASONS}."
        )
    clean_note = close_note.strip()
    if not clean_note:
        raise CaseWorkflowError("A closing note is required when closing a case.")

    old_status = case.status
    case.status = "closed"
    case.close_reason = clean_reason
    case.close_note = clean_note

    session.add(
        CaseHistory(
            case_id=case.id,
            user_id=actor.id,
            action="close",
            field="status",
            old_value=old_status,
            new_value="closed",
            reason=f"{clean_reason}: {clean_note}",
        )
    )
    session.flush()
    return case


def reopen_case(
    session: Session,
    *,
    case_id: int,
    actor: User,
    reason: str,
) -> Case:
    case = _get_case_or_error(session, case_id)
    clean_reason = reason.strip() or "Case reopened by analyst"
    old_status = case.status
    case.status = "open"
    case.close_reason = None
    case.close_note = None

    session.add(
        CaseHistory(
            case_id=case.id,
            user_id=actor.id,
            action="reopen",
            field="status",
            old_value=old_status,
            new_value="open",
            reason=clean_reason,
        )
    )
    session.flush()
    return case


def request_retry_triage(
    session: Session,
    *,
    case_id: int,
    actor: User,
) -> bool:
    return retry_case_triage(session, case_id, user_id=actor.id)
