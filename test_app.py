"""
Test Suite for KYC Document Upload & Verification Pipeline
===========================================================
"""

import pytest
import json
from app import app, db, KYCApplication, Document, VerificationStatus


@pytest.fixture
def client():
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"
    app.config["TESTING"] = True
    app.config["API_KEY"] = "test-key"
    with app.app_context():
        db.create_all()
        with app.test_client() as client:
            yield client
        db.drop_all()


@pytest.fixture
def headers():
    return {"X-API-Key": "test-key", "Content-Type": "application/json"}


@pytest.fixture
def application(client, headers):
    resp = client.post("/api/v1/applications", headers=headers, json={
        "customer_id": "CUST-001", "customer_name": "Alice Okoro",
        "customer_email": "alice@example.com", "tier": "tier2",
    })
    return json.loads(resp.data)["data"]


@pytest.fixture
def doc_payload():
    return {
        "document_type": "national_id",
        "file_name": "id_card.pdf",
        "file_size": 512000,
        "mime_type": "application/pdf",
    }


# =============================================================================
# Applications
# =============================================================================

class TestApplications:
    def test_create_application(self, client, headers):
        resp = client.post("/api/v1/applications", headers=headers, json={
            "customer_id": "C-1", "customer_name": "Bob", "customer_email": "bob@test.com"
        })
        assert resp.status_code == 201
        assert json.loads(resp.data)["data"]["status"] == "pending"

    def test_duplicate_pending_rejected(self, client, headers, application):
        resp = client.post("/api/v1/applications", headers=headers, json={
            "customer_id": "CUST-001", "customer_name": "Alice", "customer_email": "a@b.com"
        })
        assert resp.status_code == 409

    def test_missing_fields(self, client, headers):
        resp = client.post("/api/v1/applications", headers=headers, json={"customer_id": "C-2"})
        assert resp.status_code == 400

    def test_list_applications(self, client, headers, application):
        resp = client.get("/api/v1/applications", headers=headers)
        assert json.loads(resp.data)["meta"]["total"] == 1

    def test_filter_by_status(self, client, headers, application):
        resp = client.get("/api/v1/applications?status=pending", headers=headers)
        assert json.loads(resp.data)["meta"]["total"] == 1
        resp = client.get("/api/v1/applications?status=approved", headers=headers)
        assert json.loads(resp.data)["meta"]["total"] == 0

    def test_get_application(self, client, headers, application):
        resp = client.get(f"/api/v1/applications/{application['id']}", headers=headers)
        assert resp.status_code == 200
        assert json.loads(resp.data)["data"]["customer_name"] == "Alice Okoro"


# =============================================================================
# Document Upload
# =============================================================================

class TestDocumentUpload:
    def test_upload_document(self, client, headers, application, doc_payload):
        resp = client.post(f"/api/v1/applications/{application['id']}/documents",
                           headers=headers, json=doc_payload)
        assert resp.status_code == 201
        data = json.loads(resp.data)["data"]
        assert data["document_type"] == "national_id"
        assert data["status"] == "pending"

    def test_invalid_document_type(self, client, headers, application):
        resp = client.post(f"/api/v1/applications/{application['id']}/documents",
                           headers=headers, json={
                               "document_type": "selfie", "file_name": "me.jpg",
                               "file_size": 1000, "mime_type": "image/jpeg"
                           })
        assert resp.status_code == 400

    def test_invalid_file_extension(self, client, headers, application):
        resp = client.post(f"/api/v1/applications/{application['id']}/documents",
                           headers=headers, json={
                               "document_type": "national_id", "file_name": "doc.exe",
                               "file_size": 1000, "mime_type": "application/pdf"
                           })
        assert resp.status_code == 400

    def test_file_too_large(self, client, headers, application):
        resp = client.post(f"/api/v1/applications/{application['id']}/documents",
                           headers=headers, json={
                               "document_type": "national_id", "file_name": "big.pdf",
                               "file_size": 10 * 1024 * 1024, "mime_type": "application/pdf"
                           })
        assert resp.status_code == 400

    def test_duplicate_doc_type_rejected(self, client, headers, application, doc_payload):
        client.post(f"/api/v1/applications/{application['id']}/documents",
                    headers=headers, json=doc_payload)
        resp = client.post(f"/api/v1/applications/{application['id']}/documents",
                           headers=headers, json=doc_payload)
        assert resp.status_code == 409

    def test_can_reupload_after_rejection(self, client, headers, application, doc_payload):
        # Upload and reject
        resp = client.post(f"/api/v1/applications/{application['id']}/documents",
                           headers=headers, json=doc_payload)
        doc_id = json.loads(resp.data)["data"]["id"]
        client.post(f"/api/v1/documents/{doc_id}/reject", headers=headers,
                    json={"reason": "Blurry"})

        # Should be able to upload same type again
        resp = client.post(f"/api/v1/applications/{application['id']}/documents",
                           headers=headers, json=doc_payload)
        assert resp.status_code == 201

    def test_nonexistent_application(self, client, headers, doc_payload):
        resp = client.post("/api/v1/applications/fake/documents",
                           headers=headers, json=doc_payload)
        assert resp.status_code == 404


# =============================================================================
# Document Review
# =============================================================================

class TestDocumentReview:
    def _upload(self, client, headers, app_id, doc_type="national_id"):
        resp = client.post(f"/api/v1/applications/{app_id}/documents", headers=headers, json={
            "document_type": doc_type, "file_name": f"{doc_type}.pdf",
            "file_size": 100000, "mime_type": "application/pdf"
        })
        return json.loads(resp.data)["data"]

    def test_approve_document(self, client, headers, application):
        doc = self._upload(client, headers, application["id"])
        resp = client.post(f"/api/v1/documents/{doc['id']}/approve", headers=headers,
                           json={"reviewer_id": "reviewer-1"})
        assert resp.status_code == 200
        assert json.loads(resp.data)["data"]["status"] == "approved"

    def test_reject_document(self, client, headers, application):
        doc = self._upload(client, headers, application["id"])
        resp = client.post(f"/api/v1/documents/{doc['id']}/reject", headers=headers,
                           json={"reason": "Document is expired", "reviewer_id": "reviewer-1"})
        assert resp.status_code == 200
        data = json.loads(resp.data)["data"]
        assert data["status"] == "rejected"
        assert data["rejection_reason"] == "Document is expired"

    def test_reject_requires_reason(self, client, headers, application):
        doc = self._upload(client, headers, application["id"])
        resp = client.post(f"/api/v1/documents/{doc['id']}/reject", headers=headers, json={})
        assert resp.status_code == 400

    def test_cannot_approve_already_approved(self, client, headers, application):
        doc = self._upload(client, headers, application["id"])
        client.post(f"/api/v1/documents/{doc['id']}/approve", headers=headers)
        resp = client.post(f"/api/v1/documents/{doc['id']}/approve", headers=headers)
        assert resp.status_code == 400


# =============================================================================
# Application Workflow
# =============================================================================

class TestApplicationWorkflow:
    def _full_setup(self, client, headers, application):
        """Upload a document, approve it, then submit the application."""
        # Upload
        resp = client.post(f"/api/v1/applications/{application['id']}/documents",
                           headers=headers, json={
                               "document_type": "national_id", "file_name": "id.pdf",
                               "file_size": 50000, "mime_type": "application/pdf"
                           })
        doc_id = json.loads(resp.data)["data"]["id"]

        # Approve document
        resp = client.post(f"/api/v1/documents/{doc_id}/approve", headers=headers,
                           json={"reviewer_id": "reviewer-1"})
        assert json.loads(resp.data)["data"]["status"] == "approved"

        # Submit for review
        resp = client.post(f"/api/v1/applications/{application['id']}/submit", headers=headers)
        assert json.loads(resp.data)["data"]["status"] == "under_review"
        return doc_id

    def test_submit_requires_documents(self, client, headers, application):
        resp = client.post(f"/api/v1/applications/{application['id']}/submit", headers=headers)
        assert resp.status_code == 400

    def test_submit_for_review(self, client, headers, application):
        client.post(f"/api/v1/applications/{application['id']}/documents",
                    headers=headers, json={
                        "document_type": "passport", "file_name": "passport.jpg",
                        "file_size": 80000, "mime_type": "image/jpeg"
                    })
        resp = client.post(f"/api/v1/applications/{application['id']}/submit", headers=headers)
        assert resp.status_code == 200
        assert json.loads(resp.data)["data"]["status"] == "under_review"

    def test_full_approval_workflow(self, client, headers):
        """End-to-end: create app -> upload doc -> approve doc -> submit -> approve app."""
        # Create application
        resp = client.post("/api/v1/applications", headers=headers, json={
            "customer_id": "CUST-FULL", "customer_name": "Full Test",
            "customer_email": "full@test.com"
        })
        assert resp.status_code == 201
        app_id = json.loads(resp.data)["data"]["id"]

        # Upload document
        resp = client.post(f"/api/v1/applications/{app_id}/documents", headers=headers, json={
            "document_type": "national_id", "file_name": "id.pdf",
            "file_size": 50000, "mime_type": "application/pdf"
        })
        assert resp.status_code == 201
        doc_id = json.loads(resp.data)["data"]["id"]

        # Approve document
        resp = client.post(f"/api/v1/documents/{doc_id}/approve", headers=headers,
                           json={"reviewer_id": "admin-1"})
        assert resp.status_code == 200
        assert json.loads(resp.data)["data"]["status"] == "approved"

        # Submit application
        resp = client.post(f"/api/v1/applications/{app_id}/submit", headers=headers)
        assert resp.status_code == 200

        # Approve application
        resp = client.post(f"/api/v1/applications/{app_id}/approve", headers=headers,
                           json={"reviewer_id": "admin-1", "notes": "All clear"})
        assert resp.status_code == 200
        assert json.loads(resp.data)["data"]["status"] == "approved"

    def test_cannot_approve_with_pending_docs(self, client, headers, application):
        # Upload but don't approve the doc
        client.post(f"/api/v1/applications/{application['id']}/documents",
                    headers=headers, json={
                        "document_type": "national_id", "file_name": "id.pdf",
                        "file_size": 50000, "mime_type": "application/pdf"
                    })
        client.post(f"/api/v1/applications/{application['id']}/submit", headers=headers)
        resp = client.post(f"/api/v1/applications/{application['id']}/approve", headers=headers)
        assert resp.status_code == 422

    def test_reject_application(self, client, headers, application):
        client.post(f"/api/v1/applications/{application['id']}/documents",
                    headers=headers, json={
                        "document_type": "national_id", "file_name": "id.pdf",
                        "file_size": 50000, "mime_type": "application/pdf"
                    })
        client.post(f"/api/v1/applications/{application['id']}/submit", headers=headers)
        resp = client.post(f"/api/v1/applications/{application['id']}/reject",
                           headers=headers, json={"reason": "Fraudulent documents"})
        assert resp.status_code == 200
        assert json.loads(resp.data)["data"]["status"] == "rejected"

    def test_reject_requires_reason(self, client, headers, application):
        resp = client.post(f"/api/v1/applications/{application['id']}/reject",
                           headers=headers, json={})
        assert resp.status_code == 400


# =============================================================================
# Stats
# =============================================================================

class TestStats:
    def test_stats(self, client, headers, application):
        resp = client.get("/api/v1/stats", headers=headers)
        data = json.loads(resp.data)["data"]
        assert data["total_applications"] == 1
        assert data["by_status"]["pending"] == 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
