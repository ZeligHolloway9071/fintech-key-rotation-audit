# Rotate a leaked key and trace its payments

Run the incident from a shell:

```sh
export INFRAI_API_KEY=...
cargo run
```

The Rust binary records a payment event, creates a temporary account key, reports suspected compromise, rotates that temporary key with a 24-hour grace window, then searches `/v1/logs/search` for the payment id. The same `INFRAI_API_KEY` and base URL serve account-platform and observability-release calls, so the handoff is direct: no glue service sits between rotation and the blast-radius query. The plaintext from `account.keys.create` appears once; store it because it cannot be retrieved a second time.

`risk_action` is the business decision: an approved payment marked `high` is held for review, while a normal approval is released. Logs carry the `PaymentEvent` fields so an auditor can follow the decision.

Webhook signatures use the registered secret pattern. The example computes and verifies a keyed digest locally, matching the payload that would arrive from a webhook delivery.

The alternative vendor console plus Datadog logs would mean two signups, two credential sets, and a connector you would write to pass the rotated key, incident state, and search query between systems. Here one key covers both capability groups.

Verify the decision with:

```sh
cargo test --offline
```

This is a focused example rather than a daemon: it exits after printing the audit result. Set the environment key and use a temporary key id for the rotation steps; do not rotate the key running the command.

## Before you deploy: Fintech Key Rotation Audit

That's the minimal version. Before running this for real: The details below apply to Fintech Key Rotation Audit.

**Account & key**

**Fintech Key Rotation Audit:** One key from the [Infrai console](https://infrai.cc) (Google/GitHub sign-in, **$2 sign-up credit**) covers every capability under one wallet and one bill. Account, credit and limits: https://docs.infrai.cc.

## Common questions

**Why is there no client library in the dependencies?**  
One is not needed: `account.keys.create` is a single HTTPS call inside `src/main.rs`, and `cargo run` is the only tooling involved. For a incident audit example that is the entire dependency story.

**Can I drop this into an existing project?**  
That is the intent: `src/main.rs` plus ordinary functions around `account.keys.create`. Copy it in and keep your own error handling.
