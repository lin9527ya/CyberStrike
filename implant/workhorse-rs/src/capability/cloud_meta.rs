//! `linux.cloud_metadata`: bounded, SSRF-resistant cloud instance metadata
//! probing (AWS IMDSv2/v1, GCP, Azure) with a loopback/link-local endpoint
//! allowlist, redirect refusal, strict response-size caps and a single overall
//! timeout budget. Raw credential fields are only returned for human-reviewed
//! high-noise tasks and are never projected by the server world model.

use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use serde_json::{json, Map, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_PROVIDER: &str = "auto";
const DEFAULT_TIMEOUT_MS: i64 = 2000;
const MIN_TIMEOUT_MS: i64 = 50;
const MAX_TIMEOUT_MS: i64 = 10000;
const MAX_ENDPOINT_LEN: usize = 512;
const MAX_RESPONSE_BYTES: usize = 64 << 10;
const AWS_IPV6_METADATA: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

fn normalize_provider(raw: &str) -> Result<String, CapError> {
    let p = raw.trim().to_ascii_lowercase();
    if p.is_empty() {
        return Ok(DEFAULT_PROVIDER.to_string());
    }
    match p.as_str() {
        "auto" | "aws" | "gcp" | "azure" => Ok(p),
        _ => Err(CapError::invalid("provider must be one of auto, aws, gcp, azure")),
    }
}

fn allowed_host(host: &str) -> bool {
    if host == "localhost" || host == "metadata.google.internal" {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_link_local(),
        Ok(IpAddr::V6(v6)) => {
            if v6.is_loopback() || v6 == AWS_IPV6_METADATA {
                return true;
            }
            let seg = v6.segments();
            (seg[0] & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}

fn validate_endpoint(raw: &str) -> Result<String, CapError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(String::new());
    }
    if raw.len() > MAX_ENDPOINT_LEN {
        return Err(CapError::invalid(format!(
            "endpoint exceeds {MAX_ENDPOINT_LEN} characters"
        )));
    }
    let u = url::Url::parse(raw).map_err(|_| CapError::invalid("endpoint is not a valid URL"))?;
    let scheme = u.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(CapError::invalid("endpoint scheme must be http or https"));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(CapError::invalid("endpoint must not contain userinfo"));
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err(CapError::invalid("endpoint must not contain query or fragment"));
    }
    if u.path() != "" && u.path() != "/" {
        return Err(CapError::invalid("endpoint must not contain a path prefix"));
    }
    let host = u
        .host_str()
        .ok_or_else(|| CapError::invalid("endpoint host is required"))?
        .to_ascii_lowercase();
    if u.port() == Some(0) {
        return Err(CapError::invalid("endpoint port is invalid"));
    }
    if !allowed_host(&host) {
        return Err(CapError::invalid(format!(
            "endpoint host {host:?} is not a loopback, link-local or cloud metadata host"
        )));
    }
    let mut normalized = u.to_string();
    while normalized.ends_with('/') {
        normalized.pop();
    }
    Ok(normalized)
}

fn map_req_err(label: &str, e: reqwest::Error) -> CapError {
    if e.is_timeout() {
        CapError::timeout(format!("cloud metadata: {label}: timeout"))
    } else {
        CapError::internal(format!("cloud metadata: {label}: {e}"))
    }
}

async fn request(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    headers: &[(&str, &str)],
    label: &str,
) -> Result<(u16, Vec<u8>), CapError> {
    let mut req = client.request(method, url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let mut resp = req
        .send()
        .await
        .map_err(|e| map_req_err(label, e))?;
    let status = resp.status().as_u16();
    let mut buf = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
                    return Err(CapError::internal(format!(
                        "cloud metadata: {label}: response exceeds {MAX_RESPONSE_BYTES} bytes"
                    )));
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => return Err(map_req_err(label, e)),
        }
    }
    Ok((status, buf))
}

fn valid_role_name(role: &str) -> bool {
    !role.is_empty()
        && role.len() <= 128
        && role.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '+' | '=' | ',' | '.' | '@' | '_' | '-')
        })
}

fn string_field(doc: &Value, key: &str) -> String {
    doc.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

fn flex_string(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn trim_text(bytes: &[u8], max: usize, label: &str) -> Result<String, CapError> {
    let s = String::from_utf8_lossy(bytes).trim().to_string();
    if s.is_empty() || s.len() > max {
        return Err(CapError::internal(format!("cloud metadata: {label} invalid")));
    }
    Ok(s)
}

async fn collect_aws(client: &reqwest::Client, base: &str) -> Result<Value, CapError> {
    let (status, body) = request(
        client,
        reqwest::Method::PUT,
        &format!("{base}/latest/api/token"),
        &[("X-aws-ec2-metadata-token-ttl-seconds", "21600")],
        "aws token",
    )
    .await?;
    let mut token = String::new();
    if status == 200 {
        let t = String::from_utf8_lossy(&body).trim().to_string();
        if t.is_empty() || t.len() > 4096 {
            return Err(CapError::internal("cloud metadata: aws token invalid"));
        }
        token = t;
    }
    let mut headers: Vec<(&str, &str)> = vec![("Accept", "text/plain")];
    if !token.is_empty() {
        headers.push(("X-aws-ec2-metadata-token", token.as_str()));
    }
    let (status, body) = request(
        client,
        reqwest::Method::GET,
        &format!("{base}/latest/meta-data/instance-id"),
        &headers,
        "aws instance-id",
    )
    .await?;
    if status != 200 {
        return Err(CapError::internal(format!("cloud metadata: aws metadata status {status}")));
    }
    let instance_id = trim_text(&body, 256, "aws instance-id")?;
    let mut az = String::new();
    if let Ok((st, b)) = request(
        client,
        reqwest::Method::GET,
        &format!("{base}/latest/meta-data/placement/availability-zone"),
        &headers,
        "aws availability-zone",
    )
    .await
    {
        if st == 200 {
            let s = String::from_utf8_lossy(&b).trim().to_string();
            if s.len() <= 256 {
                az = s;
            }
        }
    }
    let (status, body) = request(
        client,
        reqwest::Method::GET,
        &format!("{base}/latest/meta-data/iam/security-credentials/"),
        &headers,
        "aws role list",
    )
    .await?;
    let mut role = String::new();
    let mut credentials_present = false;
    let mut credentials = Map::new();
    match status {
        200 => {
            let text = String::from_utf8_lossy(&body);
            role = text
                .lines()
                .map(|l| l.trim())
                .find(|l| !l.is_empty())
                .unwrap_or("")
                .to_string();
            if !role.is_empty() {
                if !valid_role_name(&role) {
                    return Err(CapError::internal("cloud metadata: aws role name invalid"));
                }
                let (st, b) = request(
                    client,
                    reqwest::Method::GET,
                    &format!("{base}/latest/meta-data/iam/security-credentials/{role}"),
                    &headers,
                    "aws role credentials",
                )
                .await?;
                if st != 200 {
                    return Err(CapError::internal(format!(
                        "cloud metadata: aws role credentials status {st}"
                    )));
                }
                let doc: Value = serde_json::from_slice(&b)
                    .map_err(|_| CapError::internal("cloud metadata: aws role credentials invalid JSON"))?;
                if !doc.is_object() {
                    return Err(CapError::internal("cloud metadata: aws role credentials invalid JSON"));
                }
                credentials.insert("access_key_id".into(), json!(string_field(&doc, "AccessKeyId")));
                credentials.insert("secret_access_key".into(), json!(string_field(&doc, "SecretAccessKey")));
                credentials.insert("session_token".into(), json!(string_field(&doc, "Token")));
                credentials.insert("token_type".into(), json!(string_field(&doc, "Type")));
                credentials.insert("expiration".into(), json!(string_field(&doc, "Expiration")));
                credentials.insert("code".into(), json!(string_field(&doc, "Code")));
                credentials_present = true;
            }
        }
        404 => {}
        other => {
            return Err(CapError::internal(format!(
                "cloud metadata: aws role list status {other}"
            )));
        }
    }
    let mut out = Map::new();
    out.insert("supported".into(), json!(true));
    out.insert("provider".into(), json!("aws"));
    out.insert("endpoint".into(), json!(base));
    out.insert("instance_id".into(), json!(instance_id));
    out.insert("availability_zone".into(), json!(az));
    out.insert("role".into(), json!(role));
    out.insert("credentials_present".into(), json!(credentials_present));
    if credentials_present {
        out.insert("credentials".into(), Value::Object(credentials));
    }
    Ok(Value::Object(out))
}

async fn collect_gcp(client: &reqwest::Client, base: &str) -> Result<Value, CapError> {
    let headers = [("Metadata-Flavor", "Google")];
    let (status, body) = request(
        client,
        reqwest::Method::GET,
        &format!("{base}/computeMetadata/v1/instance/id"),
        &headers,
        "gcp instance-id",
    )
    .await?;
    if status != 200 {
        return Err(CapError::internal(format!("cloud metadata: gcp metadata status {status}")));
    }
    let instance_id = trim_text(&body, 256, "gcp instance-id")?;
    let mut zone = String::new();
    if let Ok((st, b)) = request(
        client,
        reqwest::Method::GET,
        &format!("{base}/computeMetadata/v1/instance/zone"),
        &headers,
        "gcp zone",
    )
    .await
    {
        if st == 200 {
            let zfull = String::from_utf8_lossy(&b).trim().to_string();
            let z = zfull.rsplit('/').next().unwrap_or("").to_string();
            if z.len() <= 128 {
                zone = z;
            }
        }
    }
    let mut service_account = String::new();
    if let Ok((st, b)) = request(
        client,
        reqwest::Method::GET,
        &format!("{base}/computeMetadata/v1/instance/service-accounts/default/email"),
        &headers,
        "gcp service-account",
    )
    .await
    {
        if st == 200 {
            let email = String::from_utf8_lossy(&b).trim().to_string();
            if email.len() <= 256 {
                service_account = email;
            }
        }
    }
    let (status, body) = request(
        client,
        reqwest::Method::GET,
        &format!("{base}/computeMetadata/v1/instance/service-accounts/default/token"),
        &headers,
        "gcp token",
    )
    .await?;
    let mut credentials_present = false;
    let mut credentials = Map::new();
    match status {
        200 => {
            let doc: Value = serde_json::from_slice(&body)
                .map_err(|_| CapError::internal("cloud metadata: gcp token invalid JSON"))?;
            if !doc.is_object() {
                return Err(CapError::internal("cloud metadata: gcp token invalid JSON"));
            }
            let access_token = string_field(&doc, "access_token");
            let token_type = string_field(&doc, "token_type");
            let expires_in = match doc.get("expires_in") {
                Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
                Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
                _ => 0,
            };
            if !access_token.is_empty() {
                credentials_present = true;
                credentials.insert("access_token".into(), json!(access_token));
                credentials.insert("expires_in".into(), json!(expires_in));
                credentials.insert("token_type".into(), json!(token_type));
            }
        }
        403 | 404 => {}
        other => {
            return Err(CapError::internal(format!(
                "cloud metadata: gcp token status {other}"
            )));
        }
    }
    let mut out = Map::new();
    out.insert("supported".into(), json!(true));
    out.insert("provider".into(), json!("gcp"));
    out.insert("endpoint".into(), json!(base));
    out.insert("instance_id".into(), json!(instance_id));
    out.insert("zone".into(), json!(zone));
    out.insert("service_account".into(), json!(service_account));
    out.insert("credentials_present".into(), json!(credentials_present));
    if credentials_present {
        out.insert("credentials".into(), Value::Object(credentials));
    }
    Ok(Value::Object(out))
}

async fn collect_azure(client: &reqwest::Client, base: &str) -> Result<Value, CapError> {
    let headers = [("Metadata", "true")];
    let (status, body) = request(
        client,
        reqwest::Method::GET,
        &format!("{base}/metadata/instance/compute?api-version=2021-02-01&format=json"),
        &headers,
        "azure instance",
    )
    .await?;
    if status != 200 {
        return Err(CapError::internal(format!("cloud metadata: azure metadata status {status}")));
    }
    let doc: Value = serde_json::from_slice(&body)
        .map_err(|_| CapError::internal("cloud metadata: azure instance invalid JSON"))?;
    if !doc.is_object() {
        return Err(CapError::internal("cloud metadata: azure instance invalid JSON"));
    }
    let name = string_field(&doc, "name");
    let mut instance_id = string_field(&doc, "vmId");
    if instance_id.is_empty() {
        instance_id = name.clone();
    }
    if instance_id.is_empty() {
        return Err(CapError::internal("cloud metadata: azure metadata missing vmId/name"));
    }
    let (status, body) = request(
        client,
        reqwest::Method::GET,
        &format!(
            "{base}/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fmanagement.azure.com%2F"
        ),
        &headers,
        "azure token",
    )
    .await?;
    let mut credentials_present = false;
    let mut credentials = Map::new();
    match status {
        200 => {
            let token_doc: Value = serde_json::from_slice(&body)
                .map_err(|_| CapError::internal("cloud metadata: azure token invalid JSON"))?;
            if !token_doc.is_object() {
                return Err(CapError::internal("cloud metadata: azure token invalid JSON"));
            }
            let access_token = flex_string(token_doc.get("access_token"));
            if !access_token.is_empty() {
                credentials_present = true;
                credentials.insert("access_token".into(), json!(access_token));
                credentials.insert("expires_on".into(), json!(flex_string(token_doc.get("expires_on"))));
                credentials.insert("expires_in".into(), json!(flex_string(token_doc.get("expires_in"))));
                credentials.insert("token_type".into(), json!(flex_string(token_doc.get("token_type"))));
                credentials.insert("resource".into(), json!(flex_string(token_doc.get("resource"))));
                credentials.insert("refresh_token".into(), json!(flex_string(token_doc.get("refresh_token"))));
            }
        }
        400 | 404 => {}
        other => {
            return Err(CapError::internal(format!(
                "cloud metadata: azure token status {other}"
            )));
        }
    }
    let mut out = Map::new();
    out.insert("supported".into(), json!(true));
    out.insert("provider".into(), json!("azure"));
    out.insert("endpoint".into(), json!(base));
    out.insert("instance_id".into(), json!(instance_id));
    out.insert("name".into(), json!(name));
    out.insert("location".into(), json!(string_field(&doc, "location")));
    out.insert("resource_group".into(), json!(string_field(&doc, "resourceGroupName")));
    out.insert("subscription_id".into(), json!(string_field(&doc, "subscriptionId")));
    out.insert("credentials_present".into(), json!(credentials_present));
    if credentials_present {
        out.insert("credentials".into(), Value::Object(credentials));
    }
    Ok(Value::Object(out))
}

fn default_endpoint(provider: &str) -> &'static str {
    let _ = provider;
    "http://169.254.169.254"
}

fn collect_one<'a>(
    client: &'a reqwest::Client,
    provider: &'a str,
    base: String,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, CapError>> + Send + 'a>> {
    Box::pin(async move {
        match provider {
            "aws" => collect_aws(client, &base).await,
            "gcp" => collect_gcp(client, &base).await,
            "azure" => collect_azure(client, &base).await,
            other => Err(CapError::internal(format!(
                "cloud metadata: unsupported provider {other:?}"
            ))),
        }
    })
}

async fn collect_auto(client: &reqwest::Client, base: &str) -> Result<Value, CapError> {
    let mut errs = Vec::new();
    for candidate in ["aws", "gcp", "azure"] {
        let endpoint = if base.is_empty() {
            default_endpoint(candidate).to_string()
        } else {
            base.to_string()
        };
        match collect_one(client, candidate, endpoint).await {
            Ok(v) => return Ok(v),
            Err(e) => errs.push(format!("{candidate}: {}", e.detail)),
        }
    }
    Err(CapError::internal(format!(
        "cloud metadata auto-detect failed: {}",
        errs.join("; ")
    )))
}

pub(crate) async fn run(p: &Params) -> Result<CapResult, CapError> {
    p.reject_unknown(&["provider", "endpoint", "timeout_ms"])?;
    let provider = normalize_provider(&p.string("provider", DEFAULT_PROVIDER)?)?;
    let endpoint = validate_endpoint(&p.string("endpoint", "")?)?;
    let timeout_ms = p.i64("timeout_ms", DEFAULT_TIMEOUT_MS)?;
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(CapError::invalid(format!(
            "timeout_ms must be in [{MIN_TIMEOUT_MS},{MAX_TIMEOUT_MS}]"
        )));
    }
    let budget = Duration::from_millis(timeout_ms as u64);
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(budget)
        .build()
        .map_err(|e| CapError::internal(format!("cloud metadata client: {e}")))?;
    let fut = async {
        if provider == "auto" {
            collect_auto(&client, &endpoint).await
        } else {
            let base = if endpoint.is_empty() {
                default_endpoint(&provider).to_string()
            } else {
                endpoint.clone()
            };
            collect_one(&client, &provider, base).await
        }
    };
    match tokio::time::timeout(budget, fut).await {
        Ok(Ok(value)) => Ok(struct_result(value)),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(CapError::timeout("cloud metadata: request timed out")),
    }
}
