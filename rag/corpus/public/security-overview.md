---
title: "Security overview"
source: website
confidentiality: public
readers: [public]
integrity: trusted
owner: Security
effective: "2025-03-01"
updated: "2026-12-19"
---
# Security overview

This page summarises how Acme protects customer data: where it is stored, how it is protected, how we test our security and how to report a vulnerability.

## Practices
- Data stays in the EU.
- Encrypted in transit and at rest.
- Annual third-party penetration tests.
- A published responsible disclosure process.

## Data location and access
Customer data is stored and processed in the EU. Only staff who need it for their work can access it, access is logged and reviewed every quarter, and staff complete security training every year.

## Encryption and keys
Traffic is encrypted with TLS. Data at rest is encrypted. Keys are stored in a managed key store and rotated regularly.

## Availability and backups
Databases are backed up every night and backups are kept for 35 days. We test restores every quarter. We aim for 99.95% availability of the API.

## Testing
Independent firms test our application and API every year. We fix findings by priority and retest.

## Reporting a vulnerability
Send reports to security@acme.test. We acknowledge them within two working days.
- Include what you found, where and how to repeat it.
- Do not access other people's data and do not disrupt the service.
- We do not take legal action against good-faith reports that follow these rules.

## Responsible disclosure steps
1. You send the report to security@acme.test.
2. We acknowledge it within two working days.
3. We investigate and tell you whether it is confirmed.
4. We fix it and may thank you publicly if you agree.

## Incident handling
We have an incident response plan with severity levels and notification duties. Customers are told about incidents that affect their data within 48 hours of confirmation.

## More information
We maintain a security overview for customers and can share our penetration test summary and sub-processor list under NDA. Employees complete security training every year.

## Contact
security@acme.test.
