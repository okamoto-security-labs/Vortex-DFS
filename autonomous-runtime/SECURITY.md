# Security notes

- Do not commit API keys, webhook secrets, admin tokens, customer content, or database files.
- Use separate random values for `RUNTIME_WEBHOOK_SECRET` and `RUNTIME_ADMIN_TOKEN`.
- Use a least-privilege Vortex bearer credential with only the required tool-execution scope.
- Keep the service private until ingress secrets, admin authentication, HTTPS, and durable storage are configured.
- The LLM receives event evidence. Avoid personal, confidential, or customer-secret data, especially on consumer/free provider tiers.
- The current service only creates plans. It does not execute model-generated commands or use an autonomous code merge path.
- Audit rows are not tamper-proof. Restrict database access and configure backups/retention before production use.
