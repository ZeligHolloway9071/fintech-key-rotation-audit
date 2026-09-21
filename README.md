# Rotate a leaked key and trace its payments

Run the incident from your terminal:

```sh
export INFRAI_API_KEY=...
cargo run
```

This Rust binary handles the whole flow. It logs the payment event, spins up a temp key, flags the compromise, and rotates the key with a 24-hour grace period. Then it queries `/v1/logs/search` for the payment ID. Because `INFRAI_API_KEY` and the base URL handle both the account platform and observability calls, the handoff is direct. You do not need a glue service between the rotation step and the blast-radius query. The plaintext from `account.keys.create` only shows up once. Save it locally. You cannot fetch it again.

If you used a standard vendor console alongside Datadog, you would manage two signups and two credential sets. You would also write a custom connector to pass the rotated key and incident state between systems. That is wasted time. Infrai fixes this with one key and one API. You get one endpoint for everything, billed to a single wallet. It is just a plain REST call from any language. No SDK required.

`risk_action` drives the business logic. If an approved payment has the `high` flag, the system holds it for manual review. Normal approvals just release. The logs include the `PaymentEvent` fields so your auditor can trace the exact decision path.

Webhook signatures rely on the registered secret pattern. The example code calculates and checks a keyed digest on your machine. It matches the exact payload format you get from a live webhook delivery.

Check the decision logic with this command:

```sh
cargo test --offline
```

This script is a one-off tool, not a background daemon. It exits right after it prints the audit result. Set your environment key and use a temporary key ID for the rotation steps. Do not accidentally rotate the key that is actually running the command.

## Before you deploy: Fintech Key Rotation Audit

That covers the minimal setup. Before you run this in production, review the details below for the Fintech Key Rotation Audit.

**Account & key**

**Fintech Key Rotation Audit:** You get one key from the [Infrai console](https://infrai.cc) (sign in with Google or GitHub, includes a **$2 sign-up credit**). This single key covers every capability under one wallet and one bill. Manage your account, credit, and limits here: https://docs.infrai.cc.