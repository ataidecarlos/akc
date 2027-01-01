//! HTTP client used by the akc CLI.

use std::collections::HashSet;
use std::io::Write;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::StatusCode;
use reqwest::blocking::{Client, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::legacy::config::Endpoint;

#[derive(Deserialize)]
struct NamesResponse {
    names: Vec<String>,
}

#[derive(Deserialize)]
struct ValueResponse {
    value: String,
}

fn make_client(endpoint: &Endpoint) -> Result<Client> {
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(format!("akc/{}", env!("CARGO_PKG_VERSION")));
    if let Some(ca_path) = endpoint.ca_cert.as_deref() {
        let pem = std::fs::read(ca_path)
            .with_context(|| format!("cannot read CA certificate {}", ca_path.display()))?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .with_context(|| format!("invalid CA certificate {}", ca_path.display()))?;
        builder = builder.add_root_certificate(cert);
    }
    builder.build().context("failed to build HTTP client")
}

fn request_builder(
    client: &Client,
    endpoint: &Endpoint,
    method: reqwest::Method,
    path: &str,
) -> Result<reqwest::blocking::RequestBuilder> {
    let url = format!("{}{}", endpoint.server_url, path);
    Ok(client.request(method, &url).bearer_auth(&endpoint.token))
}

fn root_cause(err: &(dyn std::error::Error + 'static)) -> String {
    let mut current = err;
    while let Some(next) = current.source() {
        current = next;
    }
    current.to_string()
}

fn is_tls_cert_error(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(err);
    while let Some(err) = current {
        let message = err.to_string().to_lowercase();
        if message.contains("certificate")
            || message.contains("unknownissuer")
            || message.contains("tls")
        {
            return true;
        }
        current = err.source();
    }
    false
}

fn send(request: reqwest::blocking::RequestBuilder, endpoint: &Endpoint) -> Result<Response> {
    match request.send() {
        Ok(response) => Ok(response),
        Err(err) => {
            let cause = root_cause(&err);
            if is_tls_cert_error(&err) {
                bail!(
                    "TLS certificate verification failed for {}: {cause} (check `ca_cert` and the server certificate; the server may still be running)",
                    endpoint.server_url
                )
            }
            bail!(
                "cannot reach akc server at {}: {cause} (check `server_url` and that the service is running)",
                endpoint.server_url
            )
        }
    }
}

fn check(response: Response) -> Result<Response> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let body = response.text().unwrap_or_default();
    let message = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|value| {
            value
                .get("error")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| format!("server returned {}", status));
    match status {
        StatusCode::UNAUTHORIZED => bail!("unauthorized: check `token` in the akc config"),
        _ => bail!("{message}"),
    }
}

fn secret_path(name: &str) -> Result<String> {
    crate::legacy::db::validate_name(name)?;
    let mut url = reqwest::Url::parse("http://placeholder/v1/secrets")
        .context("failed to build secret URL")?;
    url.path_segments_mut()
        .map_err(|_| anyhow::anyhow!("invalid server URL"))?
        .push(name);
    Ok(url.path().to_string())
}

pub fn get(endpoint: &Endpoint, names: &[String], json: bool, raw: bool) -> Result<()> {
    let client = make_client(endpoint)?;
    let mut values = Vec::with_capacity(names.len());
    for name in names {
        let path = secret_path(name)?;
        let request = request_builder(&client, endpoint, reqwest::Method::GET, &path)?;
        let response = check(send(request, endpoint)?)?;
        let payload: ValueResponse = response
            .json()
            .context("server returned an invalid get response")?;
        values.push((name.as_str(), payload.value));
    }

    if json {
        let map: serde_json::Map<String, Value> = values
            .into_iter()
            .map(|(name, value)| (name.to_string(), Value::String(value)))
            .collect();
        println!("{}", serde_json::to_string_pretty(&map)?);
    } else if raw {
        print!("{}", values[0].1);
        std::io::stdout().flush()?;
    } else {
        for (_, value) in values {
            println!("{value}");
        }
    }
    Ok(())
}

pub fn list(endpoint: &Endpoint, filter: &[String], json: bool) -> Result<()> {
    let client = make_client(endpoint)?;
    let request = request_builder(&client, endpoint, reqwest::Method::GET, "/v1/secrets")?;
    let response = check(send(request, endpoint)?)?;
    let payload: NamesResponse = response
        .json()
        .context("server returned an invalid list response")?;

    let names: Vec<String> = if filter.is_empty() {
        payload.names
    } else {
        let existing: HashSet<String> = payload.names.into_iter().collect();
        filter
            .iter()
            .filter(|name| existing.contains(*name))
            .cloned()
            .collect()
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&names)?);
    } else {
        for name in names {
            println!("{name}");
        }
    }
    Ok(())
}

pub fn set(endpoint: &Endpoint, name: &str, value: &str, json: bool) -> Result<()> {
    let client = make_client(endpoint)?;
    let path = secret_path(name)?;
    let request = request_builder(&client, endpoint, reqwest::Method::PUT, &path)?
        .json(&json!({ "value": value }));
    check(send(request, endpoint)?)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "status": "ok", "name": name }))?
        );
    }
    Ok(())
}

pub fn delete_many(endpoint: &Endpoint, names: &[String], json: bool) -> Result<()> {
    for name in names {
        crate::legacy::db::validate_name(name)?;
    }
    let client = make_client(endpoint)?;
    let request = request_builder(&client, endpoint, reqwest::Method::POST, "/v1/delete")?
        .json(&json!({ "names": names }));
    check(send(request, endpoint)?)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "status": "ok", "names": names }))?
        );
    }
    Ok(())
}

pub fn status(endpoint: &Endpoint, json: bool) -> Result<()> {
    let client = make_client(endpoint)?;
    let request = request_builder(&client, endpoint, reqwest::Method::GET, "/v1/status")?;
    let response = check(send(request, endpoint)?)?;
    let mut payload: Value = response
        .json()
        .context("server returned an invalid status response")?;
    if let Some(object) = payload.as_object_mut() {
        object.insert(
            "client_version".to_string(),
            json!(env!("CARGO_PKG_VERSION")),
        );
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }
    let server_version = payload
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    if server_version != env!("CARGO_PKG_VERSION") {
        eprintln!(
            "warning: client {} differs from server {}; consider updating one of them",
            env!("CARGO_PKG_VERSION"),
            server_version
        );
    }
    let field = |name: &str| -> String {
        match payload.get(name) {
            Some(Value::String(s)) => s.clone(),
            Some(other) => other.to_string(),
            None => "unknown".to_string(),
        }
    };
    println!("akc server");
    println!("  url       {}", endpoint.server_url);
    println!("  status    {}", field("status"));
    println!("  version   {}", field("version"));
    println!("  client    {}", field("client_version"));
    println!("  secrets   {}", field("secrets"));
    println!("  database  {}", field("database"));
    Ok(())
}
