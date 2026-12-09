//! Localhost-only (`127.0.0.1`) RFC 4918 WebDAV bridge backed by `BastionClient` (QUIC + TLS 1.3 mTLS).
//!
//! Enables native Finder mounting on macOS (`mount_webdav`) and Explorer mounting on Windows
//! with zero kernel extensions or macFUSE required. All network traffic leaving the machine
//! remains 100% QUIC/mTLS with Cedar + SCIM enforcement on every operation.

use crate::{BastionClient, ClientError};
use axum::{
    Router,
    body::Body,
    extract::State,
    http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header::AUTHORIZATION},
    routing::any,
};
use base64::Engine as _;
use bastion_proto::{EntryKind, FileAttr, ProtoError};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use uuid::Uuid;

#[derive(Clone)]
struct WebDavState {
    client: BastionClient,
    share: String,
    /// Per-mount CSPRNG capability token (64 hex chars / >244 bits entropy).
    /// Mounted OS clients use `http://127.0.0.1:<port>/<token>/` (required by macOS `mount_webdav`
    /// and Windows WebClient over HTTP loopback) OR HTTP Basic Auth (`bastion:<token>`).
    mount_token: String,
    expected_auth_header: String,
    /// Ephemeral in-memory store for macOS Finder metadata dotfiles (`.DS_Store`, `._*`)
    /// so Finder stays happy without polluting classified remote shares with OS metadata.
    ephemeral_dotfiles: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    let mut diff = 0u8;
    for (x, y) in ha.iter().zip(hb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Authorizes the local WebDAV request via either the per-mount capability path prefix (`/<token>/...`)
/// or HTTP Basic Auth (`Authorization: Basic base64("bastion:<token>")`), returning `(stripped_uri_path, href_prefix)`.
fn authorize_and_strip_prefix<'a>(
    state: &WebDavState,
    raw_uri_path: &'a str,
    headers: &HeaderMap,
) -> Option<(&'a str, String)> {
    let without_leading = raw_uri_path.strip_prefix('/').unwrap_or(raw_uri_path);
    let (first_seg, rest) = match without_leading.split_once('/') {
        Some((seg, tail)) => (seg, tail),
        None => (without_leading, ""),
    };
    if constant_time_eq(&state.mount_token, first_seg) {
        return Some((rest, format!("/{}", state.mount_token)));
    }
    if let Some(provided) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok())
        && constant_time_eq(&state.expected_auth_header, provided)
    {
        return Some((raw_uri_path, String::new()));
    }
    None
}

fn strip_token_prefix_from_dest<'a>(mount_token: &str, raw_path: &'a str) -> &'a str {
    let without_leading = raw_path.strip_prefix('/').unwrap_or(raw_path);
    let (first_seg, rest) = match without_leading.split_once('/') {
        Some((seg, tail)) => (seg, tail),
        None => (without_leading, ""),
    };
    if constant_time_eq(mount_token, first_seg) {
        rest
    } else {
        raw_path
    }
}

fn is_os_junk_path(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or("");
    name == ".DS_Store" || name.starts_with("._") || name == ".Spotlight-V100" || name == ".Trashes"
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

fn normalize_dav_path(raw_uri_path: &str) -> String {
    let decoded = percent_decode(raw_uri_path);
    let trimmed = decoded.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn format_attr_prop_xml(attr: &FileAttr, href_prefix: &str) -> String {
    let rel_href = if attr.kind == EntryKind::Directory {
        if attr.path == "/" {
            "/".to_string()
        } else {
            format!("{}/", percent_encode_path(&attr.path))
        }
    } else {
        percent_encode_path(&attr.path)
    };
    let href = format!("{href_prefix}{rel_href}");
    let last_mod = attr.modified_at.format("%a, %d %b %Y %H:%M:%S GMT");
    let created = attr.modified_at.format("%Y-%m-%dT%H:%M:%SZ");
    let etag = format!("\"v{}-{}\"", attr.version, attr.size);
    let res_type = if attr.kind == EntryKind::Directory {
        "<D:resourcetype><D:collection/></D:resourcetype>"
    } else {
        "<D:resourcetype/>"
    };
    let len_tag = if attr.kind == EntryKind::File {
        format!("<D:getcontentlength>{}</D:getcontentlength>", attr.size)
    } else {
        String::new()
    };
    let display_name = attr
        .path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(&attr.share);

    format!(
        "<D:response>\
         <D:href>{href}</D:href>\
         <D:propstat>\
           <D:prop>\
             <D:displayname>{}</D:displayname>\
             {res_type}\
             {len_tag}\
             <D:creationdate>{created}</D:creationdate>\
             <D:getlastmodified>{last_mod}</D:getlastmodified>\
             <D:getetag>{etag}</D:getetag>\
           </D:prop>\
           <D:status>HTTP/1.1 200 OK</D:status>\
         </D:propstat>\
         </D:response>",
        xml_escape(display_name)
    )
}

fn map_client_err(err: ClientError) -> StatusCode {
    match &err {
        ClientError::Proto(ProtoError::NotFound(_)) => StatusCode::NOT_FOUND,
        ClientError::Proto(ProtoError::AccessDenied(_)) => StatusCode::FORBIDDEN,
        ClientError::Proto(ProtoError::SessionInvalid(_)) => {
            eprintln!("[bastion-webdav] session invalid/expired: {err}");
            StatusCode::UNAUTHORIZED
        }
        ClientError::Proto(ProtoError::AlreadyExists(_)) => StatusCode::METHOD_NOT_ALLOWED,
        ClientError::Proto(ProtoError::QuotaExceeded(_)) => StatusCode::INSUFFICIENT_STORAGE,
        ClientError::Proto(ProtoError::InvalidPath(_)) => StatusCode::BAD_REQUEST,
        _ => {
            eprintln!("[bastion-webdav] backend QUIC error: {err}");
            StatusCode::BAD_GATEWAY
        }
    }
}

fn empty_response(status: StatusCode) -> Response<Body> {
    Response::builder()
        .status(status)
        .body(Body::empty())
        .unwrap()
}

async fn webdav_handler(State(state): State<WebDavState>, req: Request<Body>) -> Response<Body> {
    let headers = req.headers().clone();
    let uri_path = req.uri().path().to_string();
    let Some((stripped_path, href_prefix)) =
        authorize_and_strip_prefix(&state, &uri_path, &headers)
    else {
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header("WWW-Authenticate", "Basic realm=\"BastionFS Local Mount\"")
            .body(Body::empty())
            .unwrap();
    };

    let method = req.method().clone();
    let path = normalize_dav_path(stripped_path);

    match method.as_str() {
        "OPTIONS" => Response::builder()
            .status(StatusCode::OK)
            .header("DAV", "1, 2")
            .header("MS-Author-Via", "DAV")
            .header(
                "Allow",
                "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, MOVE, PROPFIND, LOCK, UNLOCK",
            )
            .body(Body::empty())
            .unwrap(),

        "LOCK" => {
            let token = format!("opaquelocktoken:{}", Uuid::new_v4());
            let xml = format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
                 <D:prop xmlns:D=\"DAV:\">\
                   <D:lockdiscovery>\
                     <D:activelock>\
                       <D:locktype><D:write/></D:locktype>\
                       <D:lockscope><D:exclusive/></D:lockscope>\
                       <D:depth>infinity</D:depth>\
                       <D:timeout>Second-3600</D:timeout>\
                       <D:locktoken><D:href>{token}</D:href></D:locktoken>\
                     </D:activelock>\
                   </D:lockdiscovery>\
                 </D:prop>"
            );
            Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "application/xml; charset=utf-8")
                .header("Lock-Token", format!("<{token}>"))
                .body(Body::from(xml))
                .unwrap()
        }

        "UNLOCK" => empty_response(StatusCode::NO_CONTENT),

        "PROPFIND" => handle_propfind(&state, &path, &href_prefix, &headers).await,

        "GET" | "HEAD" => {
            if is_os_junk_path(&path) {
                let data = state
                    .ephemeral_dotfiles
                    .lock()
                    .expect("dotfile lock")
                    .get(&path)
                    .cloned();
                return match data {
                    Some(bytes) => {
                        let len = bytes.len();
                        let body = if method == Method::HEAD {
                            Body::empty()
                        } else {
                            Body::from(bytes)
                        };
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("Content-Length", len.to_string())
                            .body(body)
                            .unwrap()
                    }
                    None => empty_response(StatusCode::NOT_FOUND),
                };
            }

            let attr = match state.client.stat(&state.share, &path).await {
                Ok(a) => a,
                Err(e) => return empty_response(map_client_err(e)),
            };
            if attr.kind == EntryKind::Directory {
                return empty_response(StatusCode::OK);
            }
            if method == Method::HEAD {
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("Content-Length", attr.size.to_string())
                    .header("ETag", format!("\"v{}-{}\"", attr.version, attr.size))
                    .header(
                        "Last-Modified",
                        attr.modified_at
                            .format("%a, %d %b %Y %H:%M:%S GMT")
                            .to_string(),
                    )
                    .body(Body::empty())
                    .unwrap();
            }

            match state.client.read_all(&state.share, &path).await {
                Ok(bytes) => Response::builder()
                    .status(StatusCode::OK)
                    .header("Content-Length", bytes.len().to_string())
                    .header("ETag", format!("\"v{}-{}\"", attr.version, attr.size))
                    .header(
                        "Last-Modified",
                        attr.modified_at
                            .format("%a, %d %b %Y %H:%M:%S GMT")
                            .to_string(),
                    )
                    .body(Body::from(bytes))
                    .unwrap(),
                Err(e) => empty_response(map_client_err(e)),
            }
        }

        "PUT" => {
            let Ok(bytes) = axum::body::to_bytes(req.into_body(), 256 * 1024 * 1024).await else {
                return empty_response(StatusCode::PAYLOAD_TOO_LARGE);
            };
            if is_os_junk_path(&path) {
                state
                    .ephemeral_dotfiles
                    .lock()
                    .expect("dotfile lock")
                    .insert(path, bytes.to_vec());
                return empty_response(StatusCode::CREATED);
            }
            match state.client.write_all(&state.share, &path, &bytes).await {
                Ok(_) => empty_response(StatusCode::CREATED),
                Err(e) => empty_response(map_client_err(e)),
            }
        }

        "MKCOL" => {
            if is_os_junk_path(&path) {
                return empty_response(StatusCode::CREATED);
            }
            match state.client.mkdir(&state.share, &path).await {
                Ok(_) => empty_response(StatusCode::CREATED),
                Err(e) => empty_response(map_client_err(e)),
            }
        }

        "DELETE" => {
            if is_os_junk_path(&path) {
                state
                    .ephemeral_dotfiles
                    .lock()
                    .expect("dotfile lock")
                    .remove(&path);
                return empty_response(StatusCode::NO_CONTENT);
            }
            match state.client.delete(&state.share, &path).await {
                Ok(()) => empty_response(StatusCode::NO_CONTENT),
                Err(e) => empty_response(map_client_err(e)),
            }
        }

        "MOVE" => {
            let Some(dest_raw) = headers.get("destination").and_then(|v| v.to_str().ok()) else {
                return empty_response(StatusCode::BAD_REQUEST);
            };
            let dest_path_part = dest_raw
                .strip_prefix("http://")
                .or_else(|| dest_raw.strip_prefix("https://"))
                .and_then(|rest| rest.find('/').map(|i| &rest[i..]))
                .unwrap_or(dest_raw);
            let dest = normalize_dav_path(strip_token_prefix_from_dest(
                &state.mount_token,
                dest_path_part,
            ));
            if is_os_junk_path(&path) || is_os_junk_path(&dest) {
                return empty_response(StatusCode::CREATED);
            }
            match state.client.rename(&state.share, &path, &dest).await {
                Ok(()) => empty_response(StatusCode::CREATED),
                Err(e) => empty_response(map_client_err(e)),
            }
        }

        _ => empty_response(StatusCode::METHOD_NOT_ALLOWED),
    }
}

async fn handle_propfind(
    state: &WebDavState,
    path: &str,
    href_prefix: &str,
    headers: &HeaderMap,
) -> Response<Body> {
    if is_os_junk_path(path) {
        let maybe_len = state
            .ephemeral_dotfiles
            .lock()
            .expect("dotfile lock")
            .get(path)
            .map(|b| b.len());
        return match maybe_len {
            Some(len) => {
                let href = format!("{href_prefix}{}", percent_encode_path(path));
                let xml = format!(
                    "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
                     <D:multistatus xmlns:D=\"DAV:\">\
                       <D:response>\
                         <D:href>{href}</D:href>\
                         <D:propstat>\
                           <D:prop>\
                             <D:resourcetype/>\
                             <D:getcontentlength>{len}</D:getcontentlength>\
                           </D:prop>\
                           <D:status>HTTP/1.1 200 OK</D:status>\
                         </D:propstat>\
                       </D:response>\
                     </D:multistatus>"
                );
                Response::builder()
                    .status(StatusCode::MULTI_STATUS)
                    .header("Content-Type", "application/xml; charset=utf-8")
                    .body(Body::from(xml))
                    .unwrap()
            }
            None => empty_response(StatusCode::NOT_FOUND),
        };
    }

    let attr = match state.client.stat(&state.share, path).await {
        Ok(a) => a,
        Err(e) => return empty_response(map_client_err(e)),
    };

    let depth = headers
        .get("depth")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("1");

    let mut responses = String::new();
    responses.push_str(&format_attr_prop_xml(&attr, href_prefix));

    if attr.kind == EntryKind::Directory
        && depth != "0"
        && let Ok(entries) = state.client.readdir(&state.share, path).await
    {
        for entry in &entries {
            responses.push_str(&format_attr_prop_xml(entry, href_prefix));
        }
    }

    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
         <D:multistatus xmlns:D=\"DAV:\">{responses}</D:multistatus>"
    );

    let mut resp = Response::builder()
        .status(StatusCode::MULTI_STATUS)
        .body(Body::from(xml))
        .unwrap();
    resp.headers_mut().insert(
        "Content-Type",
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    resp
}

/// Starts a localhost-only (`127.0.0.1`) WebDAV bridge for `share` protected by a fresh
/// per-mount CSPRNG HTTP Basic Auth password (`bastion:<token>`).
/// Returns `(bound_addr, per_mount_token, server_task_handle)` so callers can mount it in Finder/Explorer.
pub async fn start_localhost_webdav(
    client: BastionClient,
    share: String,
    port: u16,
) -> Result<(SocketAddr, String, tokio::task::JoinHandle<()>), ClientError> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    let addr = listener.local_addr()?;

    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("bastion:{token}"));

    let state = WebDavState {
        client,
        share,
        mount_token: token.clone(),
        expected_auth_header: format!("Basic {encoded}"),
        ephemeral_dotfiles: Arc::new(Mutex::new(HashMap::new())),
    };

    let router = Router::new()
        .route("/", any(webdav_handler))
        .route("/{*path}", any(webdav_handler))
        .with_state(state);

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    Ok((addr, token, handle))
}
