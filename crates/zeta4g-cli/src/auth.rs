//! Credential lifecycle commands backed by the canonical HTTP endpoints.

use std::{
    io::{self, Read},
    net::IpAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    str::FromStr,
};

use clap::{Args as ClapArgs, Subcommand};
use reqwest::blocking::{Client, Response};
use serde::{Deserialize, Serialize};
use zeta4g_cli_grpc::credential::{
    CredentialEnvelope, default_credential_path, load_credential_envelope,
    refresh_credential_envelope, store_credential_envelope,
};
use zeta4g_transport_security::production_client_config_from_environment;

#[derive(ClapArgs, Debug)]
pub struct Args {
    /// Credential lifecycle HTTP endpoint.
    #[arg(long, default_value = "http://127.0.0.1:9044")]
    endpoint: String,
    /// Owner-only credential envelope path.
    #[arg(long)]
    credential_file: Option<PathBuf>,
    /// Exact protocol audience stored in the envelope.
    #[arg(long, default_value = "grpc", value_parser = ["grpc", "bolt"])]
    audience: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Authenticate and save an owner-only gRPC credential envelope.
    Login {
        #[arg(long)]
        username: String,
        /// Read the password from standard input instead of a terminal prompt.
        #[arg(long)]
        password_stdin: bool,
    },
    /// Atomically consume the stored refresh credential.
    Refresh,
    /// Close the current session and remove the local envelope.
    Logout,
    /// Show the immutable principal represented by the stored credential.
    Whoami,
    /// List this principal's durable sessions.
    Sessions,
    /// Revoke one durable session owned by this principal.
    RevokeSession {
        #[arg(long)]
        session_id: String,
    },
}

#[derive(Serialize)]
struct LoginRequest<'a> {
    username: &'a str,
    password: &'a str,
    audience: &'static str,
}

#[derive(Serialize)]
struct RevokeSessionRequest<'a> {
    session_id: &'a str,
    audience: &'static str,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: String,
    access_expires_at: i64,
    refresh_expires_at: i64,
    session_id: String,
}

#[derive(Deserialize)]
struct ErrorResponse {
    error: String,
    message: String,
}

pub fn execute(args: Args) -> ExitCode {
    match execute_inner(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn execute_inner(args: Args) -> Result<(), String> {
    let endpoint = normalized_endpoint(&args.endpoint)?;
    let path = match args.credential_file {
        Some(path) => path,
        None if args.audience == "bolt" => default_bolt_credential_path()?,
        None => default_credential_path().map_err(|error| error.to_string())?,
    };
    let client = credential_client(&endpoint)?;
    match args.command {
        Command::Login {
            username,
            password_stdin,
        } => {
            let password = read_password(password_stdin)?;
            let response = checked(
                client
                    .post(format!("{endpoint}/auth/login"))
                    .json(&LoginRequest {
                        username: &username,
                        password: &password,
                        audience: audience_static(&args.audience)?,
                    })
                    .send(),
            )?
            .json::<TokenResponse>()
            .map_err(|_| "credential response was malformed".to_string())?;
            save_response(&path, &endpoint, &args.audience, response)?;
            println!("Authenticated credential saved to {}", path.display());
        }
        Command::Refresh => {
            refresh_credential_envelope(&path, unix_now()?).map_err(|error| error.to_string())?;
            println!("Credential refreshed");
        }
        Command::Logout => {
            let envelope = load_credential_envelope(&path).map_err(|error| error.to_string())?;
            checked(
                client
                    .post(format!(
                        "{endpoint}/auth/logout?audience={}",
                        envelope.audience
                    ))
                    .bearer_auth(envelope.access_token())
                    .send(),
            )?;
            std::fs::remove_file(&path)
                .map_err(|_| "failed to remove credential envelope".to_string())?;
            println!("Session closed");
        }
        Command::Whoami => {
            let response = authenticated_get(&client, &endpoint, &path, "/auth/whoami")?;
            print_json(response)?;
        }
        Command::Sessions => {
            let response = authenticated_get(&client, &endpoint, &path, "/auth/sessions")?;
            print_json(response)?;
        }
        Command::RevokeSession { session_id } => {
            let envelope = load_credential_envelope(&path).map_err(|error| error.to_string())?;
            checked(
                client
                    .post(format!("{endpoint}/auth/revoke-session"))
                    .bearer_auth(envelope.access_token())
                    .json(&RevokeSessionRequest {
                        session_id: &session_id,
                        audience: audience_static(&envelope.audience)?,
                    })
                    .send(),
            )?;
            println!("Session revoked");
        }
    }
    Ok(())
}

fn authenticated_get(
    client: &Client,
    endpoint: &str,
    path: &Path,
    route: &str,
) -> Result<Response, String> {
    let envelope = load_credential_envelope(path).map_err(|error| error.to_string())?;
    checked(
        client
            .get(format!("{endpoint}{route}?audience={}", envelope.audience))
            .bearer_auth(envelope.access_token())
            .send(),
    )
}

fn save_response(
    path: &Path,
    endpoint: &str,
    audience: &str,
    response: TokenResponse,
) -> Result<(), String> {
    let envelope = CredentialEnvelope::new(
        audience,
        endpoint,
        response.access_token,
        response.refresh_token,
        response.access_expires_at,
        response.refresh_expires_at,
        response.session_id,
    )
    .map_err(|error| error.to_string())?;
    store_credential_envelope(path, &envelope).map_err(|error| error.to_string())
}

fn audience_static(audience: &str) -> Result<&'static str, String> {
    match audience {
        "grpc" => Ok("grpc"),
        "bolt" => Ok("bolt"),
        _ => Err("unsupported credential audience".to_string()),
    }
}

fn checked(response: Result<Response, reqwest::Error>) -> Result<Response, String> {
    let response = response.map_err(|_| "credential service unavailable".to_string())?;
    if response.status().is_success() {
        return Ok(response);
    }
    let status = response.status();
    let failure = response.json::<ErrorResponse>().ok();
    Err(failure.map_or_else(
        || format!("credential request failed with HTTP {status}"),
        |failure| format!("[{}] {}", failure.error, failure.message),
    ))
}

fn print_json(response: Response) -> Result<(), String> {
    let value = response
        .json::<serde_json::Value>()
        .map_err(|_| "credential response was malformed".to_string())?;
    let output = serde_json::to_string_pretty(&value)
        .map_err(|_| "credential response was malformed".to_string())?;
    println!("{output}");
    Ok(())
}

fn normalized_endpoint(endpoint: &str) -> Result<String, String> {
    let endpoint = endpoint.trim_end_matches('/');
    let parsed = reqwest::Url::parse(endpoint)
        .map_err(|_| "credential endpoint is malformed".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("credential endpoint must use http:// or https://".to_string());
    }
    if parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || !matches!(parsed.path(), "" | "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("credential endpoint must be an exact HTTP origin".to_string());
    }
    Ok(endpoint.to_string())
}

fn credential_client(endpoint: &str) -> Result<Client, String> {
    let parsed = reqwest::Url::parse(endpoint)
        .map_err(|_| "credential endpoint is malformed".to_string())?;
    match std::env::var("ZETA4G_RUNTIME_PROFILE").as_deref() {
        Ok("local-test") => {
            validate_local_test_endpoint(&parsed)?;
            Client::builder()
                .build()
                .map_err(|_| "credential HTTP client initialization failed".to_string())
        }
        Ok("production") | Err(std::env::VarError::NotPresent) => {
            let (config, server_name) = production_client_config_from_environment(&[b"http/1.1"])
                .map_err(|error| error.to_string())?;
            validate_production_endpoint(&parsed, &server_name)?;
            Client::builder()
                .https_only(true)
                .use_preconfigured_tls(config)
                .build()
                .map_err(|_| "credential HTTPS client initialization failed".to_string())
        }
        _ => Err("runtime profile must be production or local-test".to_string()),
    }
}

fn validate_local_test_endpoint(endpoint: &reqwest::Url) -> Result<(), String> {
    let host = endpoint
        .host_str()
        .ok_or_else(|| "local-test credential endpoint has no host".to_string())?;
    let address = IpAddr::from_str(host)
        .map_err(|_| "local-test credential endpoint must use a numeric loopback".to_string())?;
    if endpoint.scheme() != "http" || !address.is_loopback() {
        return Err("local-test credential endpoint must use loopback HTTP".to_string());
    }
    Ok(())
}

fn validate_production_endpoint(endpoint: &reqwest::Url, server_name: &str) -> Result<(), String> {
    let host = endpoint
        .host_str()
        .ok_or_else(|| "production credential endpoint has no host".to_string())?;
    if endpoint.scheme() != "https" || !host.eq_ignore_ascii_case(server_name) {
        return Err(
            "production credential endpoint must use HTTPS with the configured server name"
                .to_string(),
        );
    }
    Ok(())
}

fn read_password(from_stdin: bool) -> Result<String, String> {
    if from_stdin {
        let mut password = String::new();
        io::stdin()
            .read_to_string(&mut password)
            .map_err(|_| "failed to read password from standard input".to_string())?;
        while password.ends_with(['\n', '\r']) {
            password.pop();
        }
        return Ok(password);
    }
    rpassword::prompt_password("Password: ")
        .map_err(|_| "failed to read password from terminal".to_string())
}

fn unix_now() -> Result<i64, String> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .ok_or_else(|| "system clock is outside the supported range".to_string())
}

fn default_bolt_credential_path() -> Result<PathBuf, String> {
    if let Some(home) = std::env::var_os("ZETA4G_HOME") {
        return Ok(PathBuf::from(home).join("credentials").join("bolt.json"));
    }
    dirs::home_dir()
        .map(|home| home.join(".zeta4g").join("credentials").join("bolt.json"))
        .ok_or_else(|| "credential home directory is unavailable".to_string())
}

#[cfg(test)]
mod tests {
    use super::{validate_local_test_endpoint, validate_production_endpoint};

    #[test]
    fn credential_endpoint_profiles_are_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
        let local = reqwest::Url::parse("http://127.0.0.1:9044")?;
        assert!(validate_local_test_endpoint(&local).is_ok());
        assert!(validate_production_endpoint(&local, "127.0.0.1").is_err());

        let remote_plaintext = reqwest::Url::parse("http://192.0.2.10:9044")?;
        assert!(validate_local_test_endpoint(&remote_plaintext).is_err());

        let production = reqwest::Url::parse("https://db.internal:9044")?;
        assert!(validate_production_endpoint(&production, "db.internal").is_ok());
        assert!(validate_production_endpoint(&production, "other.internal").is_err());
        assert!(validate_local_test_endpoint(&production).is_err());
        Ok(())
    }
}
