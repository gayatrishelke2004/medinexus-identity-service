"""Roles and permissions, fixed in code from section 2 of contracts/conventions.md."""

from enum import StrEnum


class Role(StrEnum):
    clinician = "clinician"
    medical_researcher = "medical_researcher"
    claims_staff = "claims_staff"
    authorization_coordinator = "authorization_coordinator"
    knowledge_manager = "knowledge_manager"
    reviewer_admin = "reviewer_admin"


class Permission(StrEnum):
    chat_use = "chat.use"
    research_use = "research.use"
    documents_upload = "documents.upload"
    cases_manage = "cases.manage"
    approvals_decide = "approvals.decide"
    users_manage = "users.manage"
    documents_publish = "documents.publish"
    gaps_review = "gaps.review"
    audit_read = "audit.read"
    evaluations_read = "evaluations.read"


ROLE_LABELS = {
    Role.clinician: "Doctor / nurse",
    Role.medical_researcher: "Medical researcher",
    Role.claims_staff: "Claims / billing staff",
    Role.authorization_coordinator: "Authorization coordinator",
    Role.knowledge_manager: "Knowledge manager",
    Role.reviewer_admin: "Reviewer / admin",
}

_P = Permission
ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.clinician: frozenset({_P.chat_use, _P.research_use}),
    Role.medical_researcher: frozenset({_P.chat_use, _P.research_use}),
    Role.claims_staff: frozenset({_P.chat_use, _P.documents_upload, _P.cases_manage}),
    Role.authorization_coordinator: frozenset({_P.chat_use, _P.documents_upload, _P.cases_manage}),
    Role.knowledge_manager: frozenset(
        {_P.chat_use, _P.research_use, _P.documents_upload, _P.documents_publish, _P.gaps_review}
    ),
    Role.reviewer_admin: frozenset(Permission),
}


def permissions_of(role: Role) -> list[Permission]:
    return [p for p in Permission if p in ROLE_PERMISSIONS[role]]
