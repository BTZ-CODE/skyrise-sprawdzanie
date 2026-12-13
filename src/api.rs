use std::fs::File;
use std::io::{Read, Write};
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use reqwest::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE};
use reqwest::redirect::Policy;
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::schema::{
    CLIENT_VERSION, ReportAckResponse, SessionInitRequest, SessionInitResponse, TriageReport,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const INIT_TIMEOUT: Duration = Duration::from_secs(15);
const REPORT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("Nie udało się zainicjować klienta HTTP: {0}")]
    ClientBuild(String),
    #[error("Błąd połączenia z API: {0}")]
    Transport(String),
    #[error("Zły lub wygasły PIN")]
    InvalidPin,
    #[error("Token uploadu wygasł lub jest nieprawidłowy")]
    InvalidToken,
    #[error("Stara wersja klienta — pobierz nową: {url}")]
    UpgradeRequired { url: String },
    #[error("Za dużo prób — odczekaj chwilę i spróbuj ponownie")]
    RateLimited,
    #[error("Raport jest za duży ({size} B, limit {limit} B)")]
    ReportTooLarge { size: usize, limit: usize },
    #[error("Raport jest za duży dla serwera")]
    ServerRejectedSize,
    #[error("Błąd serializacji/kompresji raportu: {0}")]
    Encode(String),
    #[error("Błąd odpowiedzi serwera (HTTP {status}): {message}")]
    Server { status: u16, message: String },
}

#[derive(Debug, Deserialize)]
struct ErrorBody {
    #[serde(default)]
    latest_release_url: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

pub struct ApiClient {
    base_url: String,
    http: Client,
}

impl ApiClient {
    pub fn new(base_url: &str) -> Result<Self, ApiError> {
        let trimmed = base_url.trim().trim_end_matches('/').to_string();
        if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
            return Err(ApiError::ClientBuild(
                "Adres API musi zaczynać się od https:// (lub http:// lokalnie)".to_string(),
            ));
        }

        let http = Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(Policy::none())
            .user_agent(format!("mc-triage-client/{CLIENT_VERSION}"))
            .build()
            .map_err(|e| ApiError::ClientBuild(e.to_string()))?;

        Ok(Self {
            base_url: trimmed,
            http,
        })
    }

    pub async fn init_session(
        &self,
        req: &SessionInitRequest,
    ) -> Result<SessionInitResponse, ApiError> {
        let url = format!("{}/api/v1/session/init", self.base_url);
        let resp = self
            .http
            .post(&url)
            .timeout(INIT_TIMEOUT)
            .json(req)
            .send()
            .await
            .map_err(|e| ApiError::Transport(e.to_string()))?;

        let status = resp.status();
        let body = resp
            .bytes()
            .await
            .map_err(|e| ApiError::Transport(e.to_string()))?;

        if status.is_success() {
            return serde_json::from_slice::<SessionInitResponse>(&body).map_err(|e| {
                ApiError::Server {
                    status: status.as_u16(),
                    message: format!("niepoprawny JSON odpowiedzi init: {e}"),
                }
            });
        }

        Err(map_error_status(status, &body, true))
    }

    pub async fn submit_report(
        &self,
        upload_token: &str,
        report: &TriageReport,
        max_uncompressed_bytes: usize,
    ) -> Result<ReportAckResponse, ApiError> {
        let raw_json = serde_json::to_vec(report).map_err(|e| ApiError::Encode(e.to_string()))?;
        if raw_json.len() > max_uncompressed_bytes {
            return Err(ApiError::ReportTooLarge {
                size: raw_json.len(),
                limit: max_uncompressed_bytes,
            });
        }

        let compressed = gzip_bytes(&raw_json).map_err(|e| ApiError::Encode(e.to_string()))?;

        let url = format!("{}/api/v1/session/report", self.base_url);
        let resp = self
            .http
            .post(&url)
            .timeout(REPORT_TIMEOUT)
            .header(AUTHORIZATION, format!("Bearer {upload_token}"))
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_ENCODING, "gzip")
            .body(compressed)
            .send()
            .await
            .map_err(|e| ApiError::Transport(e.to_string()))?;

        let status = resp.status();
        let body = resp
            .bytes()
            .await
            .map_err(|e| ApiError::Transport(e.to_string()))?;

        if status.is_success() {
            return serde_json::from_slice::<ReportAckResponse>(&body).map_err(|e| {
                ApiError::Server {
                    status: status.as_u16(),
                    message: format!("niepoprawny JSON odpowiedzi report: {e}"),
                }
            });
        }

        Err(map_error_status(status, &body, false))
    }
}

fn map_error_status(status: StatusCode, body: &[u8], is_init: bool) -> ApiError {
    let parsed = serde_json::from_slice::<ErrorBody>(body).ok();

    match status {
        StatusCode::UNAUTHORIZED | StatusCode::NOT_FOUND => {
            if is_init {
                ApiError::InvalidPin
            } else {
                ApiError::InvalidToken
            }
        }
        StatusCode::UPGRADE_REQUIRED => {
            let url = parsed
                .and_then(|b| b.latest_release_url)
                .filter(|u| !u.trim().is_empty())
                .unwrap_or_else(|| "sprawdź najnowszy GitHub Release".to_string());
            ApiError::UpgradeRequired { url }
        }
        StatusCode::TOO_MANY_REQUESTS => ApiError::RateLimited,
        StatusCode::PAYLOAD_TOO_LARGE => ApiError::ServerRejectedSize,
        _ => {
            let msg = parsed
                .and_then(|b| b.message.or(b.error))
                .unwrap_or_else(|| String::from_utf8_lossy(body).trim().to_string());
            let message = if msg.is_empty() {
                status.canonical_reason().unwrap_or("błąd").to_string()
            } else {
                msg
            };
            ApiError::Server {
                status: status.as_u16(),
                message,
            }
        }
    }
}

fn gzip_bytes(input: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(input)?;
    encoder.finish()
}

pub fn compute_self_sha256() -> Option<String> {
    let exe_path = std::env::current_exe().ok()?;
    let mut file = File::open(exe_path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use flate2::read::GzDecoder;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::schema::{
        ClientMeta, DnsRecordSet, NetworkSection, OsArtifacts, PrivilegeLevel, SCHEMA_VERSION,
        SessionConfig, SessionHistorySection,
    };

    struct CapturedRequest {
        request_line: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl CapturedRequest {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    async fn read_http_request(stream: &mut TcpStream) -> CapturedRequest {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];

        let header_end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF before headers");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };

        let head_str = String::from_utf8_lossy(&buf[..header_end]);
        let mut lines = head_str.lines();
        let request_line = lines.next().unwrap().to_string();
        let mut headers = Vec::new();
        let mut content_len = 0usize;

        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_string();
                let val = v.trim().to_string();
                if key.eq_ignore_ascii_case("content-length") {
                    content_len = val.parse().unwrap_or(0);
                }
                headers.push((key, val));
            }
        }

        let mut body = buf[header_end..].to_vec();
        while body.len() < content_len {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF reading body");
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);

        CapturedRequest {
            request_line,
            headers,
            body,
        }
    }

    async fn write_http_response(stream: &mut TcpStream, status: &str, json_body: &str) {
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
            json_body.len()
        );
        stream.write_all(resp.as_bytes()).await.unwrap();
        let _ = stream.shutdown().await;
    }

    fn sample_report(session_id: &str, nonce: &str) -> TriageReport {
        let now = Utc::now();
        TriageReport {
            schema_version: SCHEMA_VERSION.to_string(),
            session_id: Some(session_id.to_string()),
            challenge_nonce: Some(nonce.to_string()),
            dry_run: false,
            client_meta: ClientMeta {
                client_version: CLIENT_VERSION.to_string(),
                client_self_sha256: compute_self_sha256(),
                os: std::env::consts::OS.to_string(),
                os_version: "test".to_string(),
                arch: std::env::consts::ARCH.to_string(),
                privilege_level: PrivilegeLevel::Standard,
                boot_time_utc: None,
                scan_started_utc: now,
                scan_finished_utc: now,
            },
            network: NetworkSection::default(),
            jvm_instances: Vec::new(),
            session_history: SessionHistorySection::default(),
            os_artifacts: OsArtifacts::Unsupported,
            collector_diagnostics: Vec::new(),
        }
    }

    #[tokio::test]
    async fn init_and_report_gzip_roundtrip_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            let req1 = read_http_request(&mut s1).await;
            assert!(req1.request_line.starts_with("POST /api/v1/session/init "));
            let init_req: SessionInitRequest = serde_json::from_slice(&req1.body).unwrap();
            assert_eq!(init_req.pin, "K7M29X4Q");
            assert_eq!(init_req.schema_version, SCHEMA_VERSION);

            let init_resp = SessionInitResponse {
                session_id: "sess-123".to_string(),
                upload_token: "tok-secret-xyz".to_string(),
                challenge_nonce: "nonce-999".to_string(),
                server_time_utc: Utc::now(),
                config: SessionConfig {
                    target_domain: "play.example.pl".to_string(),
                    resolved_dns: DnsRecordSet::default(),
                    require_elevation: false,
                    enable_jcmd: true,
                    max_uncompressed_bytes: 1024 * 1024,
                },
            };
            write_http_response(
                &mut s1,
                "200 OK",
                &serde_json::to_string(&init_resp).unwrap(),
            )
            .await;

            let (mut s2, _) = listener.accept().await.unwrap();
            let req2 = read_http_request(&mut s2).await;
            assert!(
                req2.request_line
                    .starts_with("POST /api/v1/session/report ")
            );
            assert_eq!(req2.header("authorization"), Some("Bearer tok-secret-xyz"));
            assert_eq!(req2.header("content-encoding"), Some("gzip"));

            let mut decoded = String::new();
            GzDecoder::new(&req2.body[..])
                .read_to_string(&mut decoded)
                .unwrap();
            let report: TriageReport = serde_json::from_str(&decoded).unwrap();
            assert_eq!(report.session_id.as_deref(), Some("sess-123"));
            assert_eq!(report.challenge_nonce.as_deref(), Some("nonce-999"));

            let ack = ReportAckResponse {
                status: "accepted".to_string(),
                receipt_id: "rcpt-42".to_string(),
                summary_notice: "OK".to_string(),
            };
            write_http_response(&mut s2, "200 OK", &serde_json::to_string(&ack).unwrap()).await;
        });

        let client = ApiClient::new(&format!("http://{addr}")).unwrap();
        let init = client
            .init_session(&SessionInitRequest {
                pin: "K7M29X4Q".to_string(),
                client_version: CLIENT_VERSION.to_string(),
                schema_version: SCHEMA_VERSION.to_string(),
                os: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                client_self_sha256: compute_self_sha256(),
            })
            .await
            .unwrap();

        assert_eq!(init.session_id, "sess-123");
        assert_eq!(init.config.target_domain, "play.example.pl");

        let report = sample_report(&init.session_id, &init.challenge_nonce);
        let ack = client
            .submit_report(
                &init.upload_token,
                &report,
                init.config.max_uncompressed_bytes,
            )
            .await
            .unwrap();
        assert_eq!(ack.receipt_id, "rcpt-42");

        server.await.unwrap();
    }

    #[tokio::test]
    async fn maps_401_426_429_and_enforces_local_size_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for (status, body) in [
                ("401 Unauthorized", r#"{"error":"invalid_pin"}"#),
                (
                    "426 Upgrade Required",
                    r#"{"latest_release_url":"https://github.com/org/repo/releases/latest"}"#,
                ),
                ("429 Too Many Requests", r#"{"error":"rate_limited"}"#),
            ] {
                let (mut s, _) = listener.accept().await.unwrap();
                let _ = read_http_request(&mut s).await;
                write_http_response(&mut s, status, body).await;
            }
        });

        let client = ApiClient::new(&format!("http://{addr}")).unwrap();
        let init_req = SessionInitRequest {
            pin: "BADPIN00".to_string(),
            client_version: CLIENT_VERSION.to_string(),
            schema_version: SCHEMA_VERSION.to_string(),
            os: "windows".to_string(),
            arch: "x86_64".to_string(),
            client_self_sha256: None,
        };

        assert!(matches!(
            client.init_session(&init_req).await,
            Err(ApiError::InvalidPin)
        ));

        match client.init_session(&init_req).await {
            Err(ApiError::UpgradeRequired { url }) => {
                assert_eq!(url, "https://github.com/org/repo/releases/latest");
            }
            other => panic!("expected UpgradeRequired, got {other:?}"),
        }

        assert!(matches!(
            client.init_session(&init_req).await,
            Err(ApiError::RateLimited)
        ));

        let report = sample_report("s", "n");
        assert!(matches!(
            client.submit_report("tok", &report, 10).await,
            Err(ApiError::ReportTooLarge { .. })
        ));

        server.await.unwrap();
    }
}
