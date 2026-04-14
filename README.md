# KYC Document Upload & Verification Pipeline

A multi-step Know Your Customer verification workflow with document upload, validation, admin review, and application lifecycle management. Mirrors real onboarding flows at digital banks.

## Features

- **Application Management** — Create, track, and review KYC applications per customer
- **Document Upload** — File type/size validation, duplicate detection, hash-based integrity
- **Document Review** — Approve or reject individual documents with reasons
- **Application Workflow** — Pending → Under Review → Approved/Rejected lifecycle
- **Re-upload Support** — Rejected documents can be replaced with new uploads
- **Tier System** — Support for tier1/tier2/tier3 KYC levels
- **Audit Trail** — Every action logged with actor ID and timestamps
- **Pipeline Stats** — Application counts by status, total documents

## Quick Start

```bash
git clone https://github.com/yourusername/kyc-verification-pipeline.git
cd kyc-verification-pipeline
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python app.py        # Runs on :5004
pytest test_app.py -v
```

## API Reference

### Applications
| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/applications` | Create KYC application |
| `GET` | `/api/v1/applications` | List applications (filterable) |
| `GET` | `/api/v1/applications/:id` | Get application with documents |
| `POST` | `/api/v1/applications/:id/submit` | Submit for review |
| `POST` | `/api/v1/applications/:id/approve` | Approve application |
| `POST` | `/api/v1/applications/:id/reject` | Reject application |

### Documents
| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/applications/:id/documents` | Upload document |
| `POST` | `/api/v1/documents/:id/approve` | Approve document |
| `POST` | `/api/v1/documents/:id/reject` | Reject document (reason required) |

## Supported Document Types

national_id, passport, drivers_license, utility_bill, bank_statement, bvn_slip

## Design Decisions

- **Two-level approval**: Documents are reviewed individually before the application can be approved. This prevents partial approvals from slipping through.
- **Rejection enables re-upload**: Rejected documents free the slot for that document type, allowing customers to submit corrected versions without starting over.
- **File hash tracking**: SHA-256 hashes detect duplicate uploads and provide integrity verification. In production, actual file bytes would be stored in object storage.

## License

MIT
