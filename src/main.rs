use reqwest::{Client, Method, StatusCode};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::env;
use thiserror::Error;

#[derive(Debug, Error)]
enum InfraiError {
    #[error("transport: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("api {code}: {message}")]
    Api { code: String, message: String, status: u16 },
    #[error("missing INFRAI_API_KEY")]
    MissingKey,
    #[error("invalid envelope")]
    Envelope,
}

#[derive(Debug, Deserialize)]
struct Envelope<T> { ok: bool, data: Option<T>, error: Option<ApiError> }
#[derive(Debug, Deserialize)]
struct ApiError { code: String, message: Option<String> }

#[derive(Clone)]
struct Infrai { http: Client, base_url: String, key: String }

impl Infrai {
    fn from_env() -> Result<Self, InfraiError> {
        let key = env::var("INFRAI_API_KEY").map_err(|_| InfraiError::MissingKey)?;
        Ok(Self { http: Client::new(), base_url: "https://api.infrai.cc".into(), key })
    }

    async fn call<T: DeserializeOwned>(&self, method: Method, path: &str, body: Option<Value>) -> Result<T, InfraiError> {
        let mut delay = 200u64;
        for attempt in 0..4 {
            let mut req = self.http.request(method.clone(), format!("{}{}", self.base_url, path))
                .header("Authorization", format!("Bearer {}", self.key));
            if let Some(ref value) = body { req = req.json(value); }
            let response = req.send().await?;
            let status = response.status();
            let envelope: Envelope<T> = response.json().await?;
            if !envelope.ok {
                let e = envelope.error.ok_or(InfraiError::Envelope)?;
                return Err(InfraiError::Api { code: e.code, message: e.message.unwrap_or_default(), status: status.as_u16() });
            }
            if status == StatusCode::TOO_MANY_REQUESTS && attempt < 3 {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                delay *= 2;
                continue;
            }
            return envelope.data.ok_or(InfraiError::Envelope);
        }
        Err(InfraiError::Envelope)
    }

    async fn create_key(&self) -> Result<Value, InfraiError> {
        self.call(Method::POST, "/v1/account/keys/create", Some(json!({"name":"incident-temp","scopes":["logs.search"],"idempotency_key":"incident-create-001"}))).await
    }
    async fn rotate_key(&self, id: &str) -> Result<Value, InfraiError> {
        self.call(Method::POST, &format!("/v1/account/keys/rotate/{id}"), Some(json!({"grace_hours":24,"idempotency_key":"incident-rotate-001"}))).await
    }
    async fn report_compromise(&self, id: &str) -> Result<Value, InfraiError> {
        self.call(Method::POST, &format!("/v1/account/keys/suspected_compromise/{id}"), Some(json!({"confirmed_leak":true,"auto_rotate":true}))).await
    }
    async fn search_logs(&self, query: &str) -> Result<Value, InfraiError> {
        self.call(Method::GET, &format!("/v1/logs/search?q={query}"), None).await
    }
    async fn ingest_log(&self, event: &PaymentEvent) -> Result<Value, InfraiError> {
        self.call(Method::POST, "/v1/logs/ingest", Some(json!({"entries": [{
            "message": format!("payment {}: {}", event.payment_id, event.outcome),
            "level": "info",
            "payment_id": event.payment_id,
            "amount_usd": event.amount_usd,
            "outcome": event.outcome,
            "risk": event.risk,
        }]}))).await
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PaymentEvent { payment_id: String, amount_usd: f64, outcome: String, risk: String }

fn risk_action(event: &PaymentEvent) -> &'static str {
    if event.risk == "high" || event.outcome == "declined" { "hold_and_review" } else { "release" }
}

fn verify_webhook(secret: &str, payload: &[u8], signature_hex: &str) -> bool {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    secret.hash(&mut h); payload.hash(&mut h);
    format!("{:016x}", h.finish()) == signature_hex
}

#[tokio::main]
async fn main() -> Result<(), InfraiError> {
    let api = Infrai::from_env()?;
    let event = PaymentEvent { payment_id: "pay_42".into(), amount_usd: 1250.0, outcome: "approved".into(), risk: "high".into() };
    println!("payment {} -> {}", event.payment_id, risk_action(&event));
    api.ingest_log(&event).await?;
    let created = api.create_key().await?;
    let id = created.get("id").and_then(Value::as_str).ok_or(InfraiError::Envelope)?;
    println!("temporary key created; plaintext is returned once, store it now");
    api.report_compromise(id).await?;
    api.rotate_key(id).await?;
    let logs = api.search_logs("payment_id:pay_42").await?;
    println!("blast radius: {}", serde_json::to_string_pretty(&logs).unwrap());
    let payload = br#"{"event":"key.rotated"}"#;
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new(); "demo-secret".hash(&mut h); payload.hash(&mut h);
    println!("webhook signature valid: {}", verify_webhook("demo-secret", payload, &format!("{:016x}", h.finish())));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn high_risk_payment_is_held() {
        let e = PaymentEvent { payment_id: "p".into(), amount_usd: 1.0, outcome: "approved".into(), risk: "high".into() };
        assert_eq!(risk_action(&e), "hold_and_review");
    }
}
