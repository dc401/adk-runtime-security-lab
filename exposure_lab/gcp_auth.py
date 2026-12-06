"""Credentials for the lab's own Google Cloud calls (Firestore, ID tokens for the mock lab). An adapter module.

On Cloud Run the attached service account is used (era-lab-agent-sa / era-lab-sim-sa). In
Cloud Shell, set SEC_IMPERSONATE_SA to run as the least-privilege operator account instead of your
own owner identity:

  SEC_IMPERSONATE_SA=era-lab-operator-sa@PROJECT.iam.gserviceaccount.com

Your ADC login (gcloud auth application-default login) then only needs
roles/iam.serviceAccountTokenCreator on that one account (Terraform grants it to
operator_members). Terraform keeps using your own ADC, so impersonation never gets in its way.
"""
from __future__ import annotations

import os

SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]


def impersonated_account() -> str | None:
    """The service account to impersonate (SEC_IMPERSONATE_SA), or None for plain ADC."""
    return (os.environ.get("SEC_IMPERSONATE_SA") or "").strip() or None


def credentials():
    """ADC, or ADC impersonating SEC_IMPERSONATE_SA. Returns (credentials, project_or_None)."""
    import google.auth

    source, project = google.auth.default(scopes=SCOPES)
    target = impersonated_account()
    if not target:
        return source, project
    from google.auth import impersonated_credentials

    return impersonated_credentials.Credentials(source_credentials=source, target_principal=target,
                                                target_scopes=SCOPES, lifetime=3600), project


DEFAULT_DATABASE = "era-lab-db"   # the lab's named Firestore database (never "(default)"); Terraform sets ERA_FIRESTORE_DB


def firestore_database() -> str:
    """The Firestore database the lab uses: ERA_FIRESTORE_DB, else era-lab-db."""
    return os.environ.get("ERA_FIRESTORE_DB") or DEFAULT_DATABASE


def firestore_client(project: str | None = None, database: str | None = None):
    """A Firestore client for the lab's named database, using ADC, or ADC impersonating SEC_IMPERSONATE_SA."""
    from google.cloud import firestore

    if not impersonated_account():   # plain ADC: let the client find it itself
        return firestore.Client(project=project, database=database or firestore_database())
    creds, _ = credentials()
    return firestore.Client(project=project, database=database or firestore_database(), credentials=creds)


def id_token(audience: str) -> str:
    """A Google ID token for calling a private Cloud Run service (the mock lab).

    On Cloud Run: from the attached service account (metadata server). Locally: from your ADC
    impersonating SEC_IMPERSONATE_SA, or a service-account key ADC. Plain user ADC cannot mint
    ID tokens for arbitrary audiences, so set SEC_IMPERSONATE_SA for local runs against Cloud Run.
    """
    from google.auth.transport.requests import Request

    target = impersonated_account()
    if target:
        from google.auth import impersonated_credentials

        creds, _ = credentials()
        idt = impersonated_credentials.IDTokenCredentials(creds, target_audience=audience, include_email=True)
        idt.refresh(Request())
        return idt.token
    from google.oauth2 import id_token as google_id_token

    return google_id_token.fetch_id_token(Request(), audience)
