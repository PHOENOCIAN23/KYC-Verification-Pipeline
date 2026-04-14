"""
KYC Document Upload & Verification Pipeline
=============================================
A file upload, validation, status tracking, and admin review workflow
for Know Your Customer (KYC) compliance. Mirrors real onboarding flows
at digital banks.

Demonstrates: multi-step workflow, document lifecycle management,
file validation, and admin review patterns.
"""

from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from functools import wraps
from datetime import datetime, timezone
from enum import Enum
import uuid
import hmac
import os
import hashlib

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL", "sqlite:///kyc.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["API_KEY"] = os.getenv("API_KEY", "dev-api-key-change-in-production")
app.config["MAX_FILE_SIZE"] = 5 * 1024 * 1024  # 5MB

db = SQLAlchemy(app)

ALLOWED_EXTENSIONS = {"pdf", "jpg", "jpeg", "png"}
ALLOWED_MIME_TYPES = {
    "application/pdf", "image/jpeg", "image/png",
}


# =============================================================================
# Models
# =============================================================================

class VerificationStatus(str, Enum):
    PENDING = "pending"
    UNDER_REVIEW = "under_review"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"


class DocumentType(str, Enum):
    NATIONAL_ID = "national_id"
    PASSPORT = "passport"
    DRIVERS_LICENSE = "drivers_license"
    UTILITY_BILL = "utility_bill"
    BANK_STATEMENT = "bank_statement"
    BVN_SLIP = "bvn_slip"


class KYCApplication(db.Model):
    """A customer's KYC application grouping all their documents."""
    __tablename__ = "kyc_applications"

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    customer_id = db.Column(db.String(50), nullable=False, index=True)
    customer_name = db.Column(db.String(200), nullable=False)
    customer_email = db.Column(db.String(255), nullable=False)
    status = db.Column(db.String(20), default=VerificationStatus.PENDING)
    tier = db.Column(db.String(10), default="tier1")  # tier1, tier2, tier3
    reviewer_id = db.Column(db.String(50), nullable=True)
    review_notes = db.Column(db.Text, nullable=True)
    reviewed_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc),
                           onupdate=lambda: datetime.now(timezone.utc))

    documents = db.relationship("Document", backref="application", lazy="joined",
                                order_by="Document.created_at")

    @property
    def document_summary(self):
        return {doc.document_type: doc.status for doc in self.documents}

    def to_dict(self, include_docs=True):
        result = {
            "id": self.id,
            "customer_id": self.customer_id,
            "customer_name": self.customer_name,
            "customer_email": self.customer_email,
            "status": self.status,
            "tier": self.tier,
            "reviewer_id": self.reviewer_id,
            "review_notes": self.review_notes,
            "reviewed_at": self.reviewed_at.isoformat() if self.reviewed_at else None,
            "document_summary": self.document_summary,
            "created_at": self.created_at.isoformat(),
        }
        if include_docs:
            result["documents"] = [d.to_dict() for d in self.documents]
        return result


class Document(db.Model):
    """An individual KYC document within an application."""
    __tablename__ = "documents"

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    application_id = db.Column(db.String(36), db.ForeignKey("kyc_applications.id"), nullable=False)
    document_type = db.Column(db.String(30), nullable=False)
    file_name = db.Column(db.String(255), nullable=False)
    file_size = db.Column(db.Integer, nullable=False)
    mime_type = db.Column(db.String(50), nullable=False)
    file_hash = db.Column(db.String(64), nullable=False)  # SHA-256 of content
    status = db.Column(db.String(20), default=VerificationStatus.PENDING)
    rejection_reason = db.Column(db.String(500), nullable=True)
    reviewer_id = db.Column(db.String(50), nullable=True)
    reviewed_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    def to_dict(self):
        return {
            "id": self.id,
            "document_type": self.document_type,
            "file_name": self.file_name,
            "file_size": self.file_size,
            "mime_type": self.mime_type,
            "file_hash": self.file_hash,
            "status": self.status,
            "rejection_reason": self.rejection_reason,
            "reviewer_id": self.reviewer_id,
            "reviewed_at": self.reviewed_at.isoformat() if self.reviewed_at else None,
            "created_at": self.created_at.isoformat(),
        }


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    action = db.Column(db.String(50), nullable=False)
    entity_type = db.Column(db.String(30), nullable=False)
    entity_id = db.Column(db.String(36), nullable=False)
    actor_id = db.Column(db.String(50), nullable=True)
    details = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    def to_dict(self):
        return {
            "id": self.id, "action": self.action, "entity_type": self.entity_type,
            "entity_id": self.entity_id, "actor_id": self.actor_id,
            "details": self.details, "created_at": self.created_at.isoformat(),
        }


# =============================================================================
# Helpers
# =============================================================================

def require_api_key(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        api_key = request.headers.get("X-API-Key")
        if not api_key or not hmac.compare_digest(api_key, app.config["API_KEY"]):
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated


def log_audit(action, entity_type, entity_id, actor_id=None, details=None):
    entry = AuditLog(action=action, entity_type=entity_type, entity_id=entity_id,
                     actor_id=actor_id, details=details)
    db.session.add(entry)


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


# =============================================================================
# Routes — Health
# =============================================================================

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "healthy", "service": "kyc-verification-pipeline", "version": "1.0.0"})


# =============================================================================
# Routes — KYC Applications
# =============================================================================

@app.route("/api/v1/applications", methods=["POST"])
@require_api_key
def create_application():
    """Create a new KYC application for a customer."""
    data = request.get_json()
    if not data:
        return jsonify({"error": "Request body required"}), 400

    customer_id = data.get("customer_id", "").strip()
    customer_name = data.get("customer_name", "").strip()
    customer_email = data.get("customer_email", "").strip()

    if not customer_id or not customer_name or not customer_email:
        return jsonify({"error": "customer_id, customer_name, and customer_email are required"}), 400

    # Check for existing pending application
    existing = KYCApplication.query.filter(
        KYCApplication.customer_id == customer_id,
        KYCApplication.status.in_([VerificationStatus.PENDING, VerificationStatus.UNDER_REVIEW])
    ).first()
    if existing:
        return jsonify({"error": "Customer already has a pending application",
                        "application_id": existing.id}), 409

    application = KYCApplication(
        customer_id=customer_id,
        customer_name=customer_name,
        customer_email=customer_email,
        tier=data.get("tier", "tier1"),
    )
    db.session.add(application)
    db.session.flush()
    log_audit("APPLICATION_CREATED", "KYCApplication", application.id, details=f"Customer: {customer_id}")
    db.session.commit()

    return jsonify({"message": "Application created", "data": application.to_dict()}), 201


@app.route("/api/v1/applications", methods=["GET"])
@require_api_key
def list_applications():
    """List applications with filters."""
    page = request.args.get("page", 1, type=int)
    per_page = min(request.args.get("per_page", 20, type=int), 100)
    status = request.args.get("status")
    customer_id = request.args.get("customer_id")

    query = KYCApplication.query
    if status:
        query = query.filter(KYCApplication.status == status)
    if customer_id:
        query = query.filter(KYCApplication.customer_id == customer_id)

    pagination = query.order_by(KYCApplication.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return jsonify({
        "data": [a.to_dict(include_docs=False) for a in pagination.items],
        "meta": {"page": pagination.page, "per_page": pagination.per_page, "total": pagination.total}
    })


@app.route("/api/v1/applications/<app_id>", methods=["GET"])
@require_api_key
def get_application(app_id):
    """Get full application with documents."""
    application = db.session.get(KYCApplication, app_id)
    if not application:
        return jsonify({"error": "Application not found"}), 404
    return jsonify({"data": application.to_dict()})


# =============================================================================
# Routes — Document Upload
# =============================================================================

@app.route("/api/v1/applications/<app_id>/documents", methods=["POST"])
@require_api_key
def upload_document(app_id):
    """
    Upload a KYC document to an application.

    Validates: file type, file size, document type, and duplicate detection.
    In production, file content would be stored in object storage (S3/GCS).
    Here we simulate with metadata + hash.
    """
    application = db.session.get(KYCApplication, app_id)
    if not application:
        return jsonify({"error": "Application not found"}), 404

    if application.status in (VerificationStatus.APPROVED, VerificationStatus.EXPIRED):
        return jsonify({"error": f"Cannot upload to {application.status} application"}), 400

    # Accept JSON for testability (simulating file upload metadata)
    data = request.get_json()
    if not data:
        return jsonify({"error": "Request body required"}), 400

    document_type = data.get("document_type", "").lower()
    file_name = data.get("file_name", "").strip()
    file_size = data.get("file_size", 0)
    mime_type = data.get("mime_type", "").strip()
    file_content_hash = data.get("file_hash", "")

    # Validate document type
    valid_types = [t.value for t in DocumentType]
    if document_type not in valid_types:
        return jsonify({"error": f"document_type must be one of: {', '.join(valid_types)}"}), 400

    # Validate file
    if not file_name:
        return jsonify({"error": "file_name is required"}), 400

    if not allowed_file(file_name):
        return jsonify({"error": f"File type not allowed. Accepted: {', '.join(ALLOWED_EXTENSIONS)}"}), 400

    if mime_type and mime_type not in ALLOWED_MIME_TYPES:
        return jsonify({"error": f"MIME type not allowed. Accepted: {', '.join(ALLOWED_MIME_TYPES)}"}), 400

    if file_size > app.config["MAX_FILE_SIZE"]:
        return jsonify({"error": f"File too large. Maximum: {app.config['MAX_FILE_SIZE'] // (1024*1024)}MB"}), 400

    if file_size <= 0:
        return jsonify({"error": "file_size must be positive"}), 400

    # Check for duplicate document type in this application
    existing = Document.query.filter_by(
        application_id=app_id, document_type=document_type
    ).filter(Document.status != VerificationStatus.REJECTED).first()
    if existing:
        return jsonify({"error": f"A {document_type} document already exists for this application",
                        "document_id": existing.id}), 409

    # Generate hash if not provided
    if not file_content_hash:
        file_content_hash = hashlib.sha256(f"{file_name}:{file_size}:{uuid.uuid4()}".encode()).hexdigest()

    doc = Document(
        application_id=app_id,
        document_type=document_type,
        file_name=file_name,
        file_size=file_size,
        mime_type=mime_type or "application/octet-stream",
        file_hash=file_content_hash,
    )
    db.session.add(doc)
    db.session.flush()

    log_audit("DOCUMENT_UPLOADED", "Document", doc.id,
              details=f"Type: {document_type}, File: {file_name}")
    db.session.commit()

    return jsonify({"message": "Document uploaded", "data": doc.to_dict()}), 201


# =============================================================================
# Routes — Document Review
# =============================================================================

@app.route("/api/v1/documents/<doc_id>/approve", methods=["POST"])
@require_api_key
def approve_document(doc_id):
    """Approve a document."""
    doc = db.session.get(Document, doc_id)
    if not doc:
        return jsonify({"error": "Document not found"}), 404

    if doc.status != VerificationStatus.PENDING:
        return jsonify({"error": f"Cannot approve a {doc.status} document"}), 400

    data = request.get_json() or {}
    doc.status = VerificationStatus.APPROVED
    doc.reviewer_id = data.get("reviewer_id", "system")
    doc.reviewed_at = datetime.now(timezone.utc)

    log_audit("DOCUMENT_APPROVED", "Document", doc.id, actor_id=doc.reviewer_id)
    db.session.commit()

    return jsonify({"message": "Document approved", "data": doc.to_dict()})


@app.route("/api/v1/documents/<doc_id>/reject", methods=["POST"])
@require_api_key
def reject_document(doc_id):
    """Reject a document with a reason."""
    doc = db.session.get(Document, doc_id)
    if not doc:
        return jsonify({"error": "Document not found"}), 404

    if doc.status != VerificationStatus.PENDING:
        return jsonify({"error": f"Cannot reject a {doc.status} document"}), 400

    data = request.get_json() or {}
    reason = data.get("reason", "").strip()
    if not reason:
        return jsonify({"error": "Rejection reason is required"}), 400

    doc.status = VerificationStatus.REJECTED
    doc.rejection_reason = reason
    doc.reviewer_id = data.get("reviewer_id", "system")
    doc.reviewed_at = datetime.now(timezone.utc)

    log_audit("DOCUMENT_REJECTED", "Document", doc.id, actor_id=doc.reviewer_id,
              details=f"Reason: {reason}")
    db.session.commit()

    return jsonify({"message": "Document rejected", "data": doc.to_dict()})


# =============================================================================
# Routes — Application Review
# =============================================================================

@app.route("/api/v1/applications/<app_id>/submit", methods=["POST"])
@require_api_key
def submit_for_review(app_id):
    """Submit application for review (requires at least one document)."""
    application = db.session.get(KYCApplication, app_id)
    if not application:
        return jsonify({"error": "Application not found"}), 404

    if application.status != VerificationStatus.PENDING:
        return jsonify({"error": f"Cannot submit a {application.status} application"}), 400

    if not application.documents:
        return jsonify({"error": "At least one document is required before submitting"}), 400

    application.status = VerificationStatus.UNDER_REVIEW
    log_audit("APPLICATION_SUBMITTED", "KYCApplication", app_id)
    db.session.commit()

    return jsonify({"message": "Application submitted for review", "data": application.to_dict()})


@app.route("/api/v1/applications/<app_id>/approve", methods=["POST"])
@require_api_key
def approve_application(app_id):
    """Approve an entire KYC application."""
    application = db.session.get(KYCApplication, app_id)
    if not application:
        return jsonify({"error": "Application not found"}), 404

    if application.status != VerificationStatus.UNDER_REVIEW:
        return jsonify({"error": "Application must be under review to approve"}), 400

    # All docs must be approved — expire session to get fresh state
    db.session.expire_all()
    all_docs = Document.query.filter_by(application_id=app_id).all()
    pending_docs = [d for d in all_docs if d.status != VerificationStatus.APPROVED]
    if pending_docs:
        return jsonify({
            "error": "All documents must be approved before approving the application",
            "pending_documents": [d.to_dict() for d in pending_docs]
        }), 422

    data = request.get_json() or {}
    application.status = VerificationStatus.APPROVED
    application.reviewer_id = data.get("reviewer_id", "system")
    application.review_notes = data.get("notes", "")
    application.reviewed_at = datetime.now(timezone.utc)

    log_audit("APPLICATION_APPROVED", "KYCApplication", app_id, actor_id=application.reviewer_id)
    db.session.commit()

    return jsonify({"message": "Application approved", "data": application.to_dict()})


@app.route("/api/v1/applications/<app_id>/reject", methods=["POST"])
@require_api_key
def reject_application(app_id):
    """Reject an entire KYC application."""
    application = db.session.get(KYCApplication, app_id)
    if not application:
        return jsonify({"error": "Application not found"}), 404

    if application.status not in (VerificationStatus.PENDING, VerificationStatus.UNDER_REVIEW):
        return jsonify({"error": f"Cannot reject a {application.status} application"}), 400

    data = request.get_json() or {}
    reason = data.get("reason", "").strip()
    if not reason:
        return jsonify({"error": "Rejection reason is required"}), 400

    application.status = VerificationStatus.REJECTED
    application.reviewer_id = data.get("reviewer_id", "system")
    application.review_notes = reason
    application.reviewed_at = datetime.now(timezone.utc)

    log_audit("APPLICATION_REJECTED", "KYCApplication", app_id, actor_id=application.reviewer_id,
              details=f"Reason: {reason}")
    db.session.commit()

    return jsonify({"message": "Application rejected", "data": application.to_dict()})


# =============================================================================
# Routes — Stats
# =============================================================================

@app.route("/api/v1/stats", methods=["GET"])
@require_api_key
def get_stats():
    """KYC pipeline statistics."""
    total = KYCApplication.query.count()
    status_counts = {}
    for s in VerificationStatus:
        status_counts[s.value] = KYCApplication.query.filter_by(status=s).count()

    return jsonify({
        "data": {
            "total_applications": total,
            "by_status": status_counts,
            "total_documents": Document.query.count(),
        }
    })


# =============================================================================
# Database Init
# =============================================================================

def init_db():
    with app.app_context():
        db.create_all()


if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=5004)
