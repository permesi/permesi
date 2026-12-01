# Submit one operator-authorized SMTP smoke message

Use this only when you control the relay account, sending domain and receiving mailbox, or have explicit permission to use all three. It bypasses signup and the outbox and sends one plain synthetic message with no token, link or customer data. Use local Mailpit for routine tests; never put provider credentials or the external recipe in CI.

For [Resend SMTP](https://resend.com/docs/send-with-smtp), create your own account, add a sending domain, publish the DNS records shown for that domain and wait until it verifies. Create a sending-only API key restricted to that domain. Use `smtp.resend.com`, port `465`, `implicit`, username `resend`, and the key as the SMTP password. Turn **open and click tracking off** for authentication mail; do not let a provider rewrite verification or recovery links.

For this local smoke only, have your secret manager mount a private, operator-readable JSON file containing string fields `username` and `password`. Pass only the path, never either value. Keep the file outside the checkout; do not use command-line literals, shell history, `.envrc` or a CI secret. For a deployment, instead provision those fields in the workload’s OpenBao KV v2 `smtp` record (under the configured KV mount) and select `--smtp-credential-source openbao`; the service never reads this smoke file.

Run in a trusted Bash shell. The prompts read the verified sender and the *one exact* authorized recipient, not a list or a delivery domain. Use bare addresses with a lowercase DNS domain and an ASCII local part containing letters, numbers, `.`, `_`, `+` or `-`. The local part is case-sensitive and never rewritten. Review the relay settings and both addresses before opting in:

```bash
(
  set +x
  export PERMESI_SMTP_EXTERNAL_HOST=smtp.resend.com
  export PERMESI_SMTP_EXTERNAL_PORT=465
  export PERMESI_SMTP_EXTERNAL_TLS=implicit
  export PERMESI_SMTP_EXTERNAL_CREDENTIALS_FILE=/run/secrets/operator-smoke.json
  unset PERMESI_SMTP_EXTERNAL_CA_PEM
  read -r -p 'Verified sender mailbox: ' PERMESI_SMTP_EXTERNAL_FROM
  read -r -p 'Single authorized recipient mailbox: ' PERMESI_SMTP_EXTERNAL_TEST_RECIPIENT
  export PERMESI_SMTP_EXTERNAL_FROM PERMESI_SMTP_EXTERNAL_TEST_RECIPIENT
  PERMESI_SMTP_EXTERNAL_TEST=1 just test-smtp-external
)
```

The smoke requires implicit TLS or mandatory STARTTLS, verifies the chain and relay identity, then authenticates. For a private relay only, `PERMESI_SMTP_EXTERNAL_CA_PEM` can contain its trusted public CA certificate; this is independent of API, OpenBao and host-wide TLS settings. No plaintext fallback or automatic retry exists. Success means the relay accepted the message after DATA, **not** that it arrived in an inbox. Inspect the authorized mailbox yourself to claim receipt. After a timeout the result can be ambiguous; check the provider before sending again. Unmount the smoke file and revoke the temporary key when finished.

Other documented endpoints (not live-tested) use the same sender:

| Relay | Host and port | TLS and credentials |
| --- | --- | --- |
| [SES Frankfurt](https://docs.aws.amazon.com/general/latest/gr/ses.html#ses_smtp_endpoints) | `email-smtp.eu-central-1.amazonaws.com:587` | `starttls`; use [regional SMTP credentials](https://docs.aws.amazon.com/ses/latest/dg/smtp-credentials.html), not an AWS console password |
| [Mailgun EU](https://documentation.mailgun.com/docs/mailgun/api-reference/api-overview) | `smtp.eu.mailgun.org:587` | `starttls`; use the sending domain's [SMTP credentials](https://documentation.mailgun.com/docs/mailgun/user-manual/sending-messages/send-smtp) |
| [Postmark transactional](https://postmarkapp.com/developer/user-guide/send-email-with-smtp) | `smtp.postmarkapp.com:587` | `starttls`; use the transactional stream's SMTP token credentials |
| [Brevo](https://developers.brevo.com/docs/supabase-smtp-integration) | `smtp-relay.brevo.com:587` | `starttls`; use the SMTP login and SMTP key |
| [Custom/Postfix](https://www.postfix.org/TLS_README.html) | Operator-provided submission hostname and port | Supply the matching `implicit` or `starttls` mode, trusted certificate and SMTP credentials |

Keep the standard Mailpit instance capture-only. If an operator separately needs [manual release](https://mailpit.axllent.org/docs/configuration/smtp-relay/), use a **separate protected instance** with restricted UI/API access, secret-mounted `MP_SMTP_RELAY_CONFIG`, verified upstream TLS and an anchored allowlist matching one literal mailbox (escape regex metacharacters). Inspect the single envelope recipient before each manual release. Do not enable relay-all, relay-matching or forwarding.

To verify the operator entrypoint **without a real send**, run the exact loopback proof below. It supplies its own short-lived certificate, synthetic credentials and private listener, and tests acceptance and rejection. Do not substitute an unfiltered `--ignored` run: that would select the operator test too.

```bash
cargo test --locked -p permesi --test smtp_external -- --ignored --exact loopback::guarded_tls_submission_reports_only_relay_outcome
```
