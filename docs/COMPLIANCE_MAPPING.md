# Control mapping (starting point, not an attestation)

Mappings live in `policies/policies.json` and flow into findings, `/findings`, and the executive report.
Validate with your assessor. Mapping a control is not the same as satisfying it.

| Rule | Detects | NIST 800-53 | CIS | PCI-DSS | FedRAMP |
|---|---|---|---|---|---|
| STO-001 | Public object storage | AC-3, AC-6 | 2.1.5 | 1.3 | AC-3 |
| STO-002 | Unencrypted storage | SC-28 | 2.1.1 | 3.5 | SC-28 |
| STO-003 | Versioning off | CP-9 | 2.1.3 | | |
| STO-004 | Access logging off | AU-2, AU-12 | | 10.2 | AU-2 |
| NET-001 | Unapproved ingress | SC-7, AC-4 | 5.2 | 1.2 | SC-7 |
| IAM-001 | IAM drift / wildcards | AC-2, AC-6 | 1.16 | 7.1 | AC-6 |
| KMS-001 | Key rotation off | SC-12 | 3.8 | 3.6 | SC-12 |
| DB-001 | Public database | SC-7, AC-3 | | 1.3 | SC-7 |
| DB-002 | DB encryption off | SC-28 | | 3.5 | SC-28 |
| DB-003 | Backup retention | CP-9 | | | |
| RES-001/002 | Missing / shadow resources | CM-3, CM-6, CM-8, CM-2 | | | |

Audit chain supports AU-9 (protection of audit information) and AU-10 (non-repudiation) when anchored to immutable storage.
