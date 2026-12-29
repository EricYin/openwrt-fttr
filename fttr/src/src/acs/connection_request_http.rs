use crate::provisioning::model::ConnectionRequest;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Incoming;
use hyper::client::conn::http1::{self, SendRequest};
use hyper::{header, HeaderMap, Request, StatusCode, Uri};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::connect::HttpConnector;
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;
use tower_service::Service;

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(super) enum Outcome {
    Accepted { http_status: u16 },
    Rejected { http_status: u16 },
    AuthenticationRejected { http_status: u16 },
    DigestChallengeUnavailable { http_status: u16 },
    InvalidUrl,
    AddressUnresolved,
    MissingCredentials,
    TransportError,
    ResponseTooLarge,
    Requesting,
    Superseded,
    Unauthenticated,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Target {
    scheme: String,
    pub(super) address: SocketAddr,
    pub(super) suffix: String,
}

impl Target {
    pub(super) fn from_static(ip: IpAddr, config: &ConnectionRequest) -> Self {
        let suffix = if config.path.is_empty() {
            "/".to_owned()
        } else {
            config.path.clone()
        };
        Self {
            scheme: "http".into(),
            address: SocketAddr::new(ip, config.port.get()),
            suffix,
        }
    }
    pub(super) fn effective(mut self, config: &ConnectionRequest) -> Self {
        self.address.set_port(config.port.get());
        self
    }
    pub(super) fn parse(url: &str, peer: &str) -> Result<Self, Outcome> {
        if url.len() > 2048
            || url.chars().any(|c| c.is_control() || c.is_whitespace())
            || url.contains(['@', '#', '\\'])
        {
            return Err(Outcome::InvalidUrl);
        }
        let (scheme, rest) = url.split_once("://").ok_or(Outcome::InvalidUrl)?;
        let default_port = match scheme {
            "http" => 80,
            "https" => 443,
            _ => return Err(Outcome::InvalidUrl),
        };
        let boundary = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..boundary];
        let address = match authority.parse::<SocketAddr>() {
            Ok(address) => address,
            Err(_) => {
                let host = authority
                    .strip_prefix('[')
                    .and_then(|h| h.strip_suffix(']'))
                    .unwrap_or(authority);
                let ip = host.parse::<IpAddr>().map_err(|_| Outcome::InvalidUrl)?;
                if ip.is_ipv6() && !authority.starts_with('[') {
                    return Err(Outcome::InvalidUrl);
                }
                SocketAddr::new(ip, default_port)
            }
        };
        if address.port() == 0 || peer.parse::<IpAddr>().ok() != Some(address.ip()) {
            return Err(Outcome::InvalidUrl);
        }
        let suffix = &rest[boundary..];
        let slash = if suffix.starts_with('/') { "" } else { "/" };
        Ok(Self {
            scheme: scheme.into(),
            address,
            suffix: format!("{slash}{suffix}"),
        })
    }
}

#[cfg(test)]
pub(super) fn request(target: &Target, credentials: &ConnectionRequest) -> Outcome {
    crate::runtime::block_on(request_async(target, credentials, |_| true))
}

pub(super) async fn request_async(
    target: &Target,
    credentials: &ConnectionRequest,
    allowed: impl FnMut(bool) -> bool,
) -> Outcome {
    if !credentials.credentials_available()
        || !credentials
            .authorization
            .load(std::sync::atomic::Ordering::Acquire)
    {
        return Outcome::MissingCredentials;
    }
    let address = target.clone().effective(credentials).address;
    let url = format!("{}://{}{}", target.scheme, address, target.suffix);
    tokio::time::timeout(
        Duration::from_secs(5),
        exchange(&url, &target.suffix, credentials, allowed),
    )
    .await
    .unwrap_or(Outcome::TransportError)
}

type Connector = HttpsConnector<HttpConnector>;

fn connector() -> &'static Connector {
    static CONNECTOR: OnceLock<Connector> = OnceLock::new();
    CONNECTOR.get_or_init(|| {
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(Duration::from_secs(2)));
        hyper_rustls::HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .wrap_connector(http)
    })
}

/// A single live HTTP/1 connection. Some CPEs bind the digest nonce to the TCP
/// connection that issued the 401 challenge, so the authenticated retry is
/// written to this socket whenever the CPE keeps it open.
struct Connection {
    sender: SendRequest<Empty<Bytes>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn connect(url: &str) -> Result<Connection, Outcome> {
    let uri: Uri = url.parse().map_err(|_| Outcome::InvalidUrl)?;
    let mut connector = connector().clone();
    std::future::poll_fn(|cx| connector.poll_ready(cx))
        .await
        .map_err(|_| Outcome::TransportError)?;
    let stream = connector
        .call(uri)
        .await
        .map_err(|_| Outcome::TransportError)?;
    let (sender, connection) = http1::Builder::new()
        .title_case_headers(true)
        .max_buf_size(16 * 1024)
        .handshake::<_, Empty<Bytes>>(stream)
        .await
        .map_err(|_| Outcome::TransportError)?;
    let task = crate::runtime::spawn(async move {
        let _ = connection.await;
    });
    Ok(Connection { sender, task })
}

fn build_request(
    url: &str,
    authorization: Option<String>,
) -> Result<Request<Empty<Bytes>>, Outcome> {
    let uri: Uri = url.parse().map_err(|_| Outcome::InvalidUrl)?;
    let authority = uri.authority().ok_or(Outcome::InvalidUrl)?.as_str();
    let target = uri.path_and_query().map_or_else(
        || "/".to_owned(),
        |path| {
            let path = path.as_str();
            if path.starts_with('/') {
                path.to_owned()
            } else {
                format!("/{path}")
            }
        },
    );
    let mut request = Request::get(target.as_str()).header(header::HOST, authority);
    if let Some(value) = authorization {
        request = request.header(header::AUTHORIZATION, value);
    }
    request.body(Empty::new()).map_err(|_| Outcome::InvalidUrl)
}

async fn read_response(
    response: hyper::Response<Incoming>,
) -> Result<(StatusCode, HeaderMap), Outcome> {
    let (parts, body) = response.into_parts();
    if parts
        .headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len())
        .sum::<usize>()
        > 8192
        || parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .is_some_and(|size| size > 8192)
    {
        return Err(Outcome::ResponseTooLarge);
    }
    Limited::new(body, 8192).collect().await.map_err(|error| {
        if error.is::<http_body_util::LengthLimitError>() {
            Outcome::ResponseTooLarge
        } else {
            Outcome::TransportError
        }
    })?;
    Ok((parts.status, parts.headers))
}

async fn get(
    connection: &mut Connection,
    url: &str,
    authorization: Option<String>,
) -> Result<(StatusCode, HeaderMap), Outcome> {
    let request = build_request(url, authorization)?;
    let response = connection
        .sender
        .send_request(request)
        .await
        .map_err(|_| Outcome::TransportError)?;
    read_response(response).await
}

async fn retry(
    connection: &mut Connection,
    url: &str,
    authorization: String,
) -> Result<(StatusCode, HeaderMap), Outcome> {
    if connection.sender.ready().await.is_ok() {
        let request = build_request(url, Some(authorization.clone()))?;
        match connection.sender.try_send_request(request).await {
            Ok(response) => return read_response(response).await,
            Err(mut error) => {
                // Only resend when the request never left our side; otherwise
                // the CPE may already have processed the wake-up.
                if error.take_message().is_none() {
                    return Err(Outcome::TransportError);
                }
            }
        }
    }
    let mut fresh = connect(url).await?;
    let request = build_request(url, Some(authorization))?;
    let response = fresh
        .sender
        .send_request(request)
        .await
        .map_err(|_| Outcome::TransportError)?;
    read_response(response).await
}

async fn exchange(
    url: &str,
    path: &str,
    credentials: &ConnectionRequest,
    mut allowed: impl FnMut(bool) -> bool,
) -> Outcome {
    if !allowed(false) {
        return Outcome::Superseded;
    }
    let mut connection = match connect(url).await {
        Ok(connection) => connection,
        Err(outcome) => return outcome,
    };
    let (status, headers) = match get(&mut connection, url, None).await {
        Ok(v) => v,
        Err(e) => return e,
    };
    if status != StatusCode::UNAUTHORIZED {
        return if matches!(status.as_u16(), 200 | 204) {
            Outcome::Unauthenticated
        } else {
            Outcome::Rejected {
                http_status: status.as_u16(),
            }
        };
    }
    let prompt = headers
        .get_all(header::WWW_AUTHENTICATE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| digest_auth::parse(v).ok());
    let Some(mut prompt) = prompt else {
        return Outcome::DigestChallengeUnavailable { http_status: 401 };
    };
    let context = digest_auth::AuthContext::new(&credentials.username, &credentials.password, path);
    let authorization = match prompt.respond(&context) {
        Ok(answer) => answer.to_string(),
        Err(_) => return Outcome::DigestChallengeUnavailable { http_status: 401 },
    };
    if !credentials
        .authorization
        .load(std::sync::atomic::Ordering::Acquire)
    {
        return Outcome::MissingCredentials;
    }
    if !allowed(true) {
        return Outcome::Superseded;
    }
    match retry(&mut connection, url, authorization).await {
        Ok((status, _)) if matches!(status.as_u16(), 200 | 204) => Outcome::Accepted {
            http_status: status.as_u16(),
        },
        Ok((StatusCode::UNAUTHORIZED, _)) => Outcome::AuthenticationRejected { http_status: 401 },
        Ok((status, _)) => Outcome::Rejected {
            http_status: status.as_u16(),
        },
        Err(outcome) => outcome,
    }
}
