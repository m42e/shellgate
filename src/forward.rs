use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    num::NonZeroU16,
    time::Duration,
};

use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Request, State},
    http::{
        HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version, header,
        uri::PathAndQuery,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, get, put},
};
use hyper::{client::conn::http1, upgrade::OnUpgrade};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::{
    io::copy_bidirectional,
    net::TcpStream,
    sync::watch,
    time::{interval, timeout},
};
use url::Url;

use crate::{
    SharedState, api_error, authenticated_session, origin_is_valid, persist, session_is_active,
    to_completion,
};

pub(crate) struct ForwardPorts {
    // Dropping a sender closes connections opened under that approval.
    approvals: BTreeMap<NonZeroU16, watch::Sender<()>>,
}

impl ForwardPorts {
    pub fn new(ports: &BTreeSet<NonZeroU16>) -> Self {
        Self {
            approvals: ports
                .iter()
                .map(|&port| (port, watch::Sender::new(())))
                .collect(),
        }
    }
}

pub fn management_routes() -> Router<SharedState> {
    Router::new()
        .route("/api/ports", get(list_ports))
        .route("/api/ports/{port}", put(add_port).delete(remove_port))
        .layer(middleware::from_fn(no_store))
}

pub fn proxy_routes() -> Router<SharedState> {
    Router::new()
        .route("/port/{port}", any(forward))
        .route("/port/{port}/", any(forward))
        .route("/port/{port}/{*rest}", any(forward))
        .layer(middleware::from_fn(no_store))
}

async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn list_ports(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if authenticated_session(&state, &headers, false)
        .await
        .is_none()
    {
        return api_error(StatusCode::UNAUTHORIZED, "session_expired");
    }
    let persistent = state.persistent.lock().await;
    Json(json!({ "ports": persistent.forward_ports })).into_response()
}

async fn add_port(
    State(state): State<SharedState>,
    Path(port): Path<NonZeroU16>,
    headers: HeaderMap,
) -> Response {
    to_completion(update_port(state, port, headers, true)).await
}

async fn remove_port(
    State(state): State<SharedState>,
    Path(port): Path<NonZeroU16>,
    headers: HeaderMap,
) -> Response {
    to_completion(update_port(state, port, headers, false)).await
}

async fn update_port(
    state: SharedState,
    port: NonZeroU16,
    headers: HeaderMap,
    enable: bool,
) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    // A current session can always revoke an approval.
    if authenticated_session(&state, &headers, enable)
        .await
        .is_none()
    {
        let error = if enable {
            "recent_passkey_sign_in_required"
        } else {
            "session_expired"
        };
        return api_error(StatusCode::UNAUTHORIZED, error);
    }

    let mut persistent = state.persistent.lock().await;
    if persistent.forward_ports.contains(&port) == enable {
        return StatusCode::NO_CONTENT.into_response();
    }
    let mut live = state.forward_ports.lock().await;
    let mut updated = persistent.clone();
    if enable {
        updated.forward_ports.insert(port);
    } else {
        updated.forward_ports.remove(&port);
    }
    if persist(&state, &updated).await.is_err() {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "state_persistence_failed",
        );
    }
    *persistent = updated;
    if enable {
        live.approvals.insert(port, watch::Sender::new(()));
    } else {
        live.approvals.remove(&port);
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn forward(State(state): State<SharedState>, mut request: Request) -> Response {
    let Some(session) = authenticated_session(&state, request.headers(), false).await else {
        return api_error(StatusCode::UNAUTHORIZED, "session_expired");
    };
    let path = &request.uri().path()["/port/".len()..];
    let (port_text, suffix) = path.split_once('/').unwrap_or((path, ""));
    let Ok(port) = port_text.parse::<NonZeroU16>() else {
        return api_error(StatusCode::NOT_FOUND, "port_not_forwarded");
    };
    if port.to_string() != port_text {
        return api_error(StatusCode::NOT_FOUND, "port_not_forwarded");
    }

    let Some(mut approval) = state
        .forward_ports
        .lock()
        .await
        .approvals
        .get(&port)
        .map(watch::Sender::subscribe)
    else {
        return api_error(StatusCode::NOT_FOUND, "port_not_forwarded");
    };
    let headers = request.headers();
    // A worker could keep serving a port from its cache after the approval ends.
    if headers.contains_key("service-worker")
        || header_has_token(
            headers,
            HeaderName::from_static("sec-fetch-dest"),
            "serviceworker",
        )
    {
        return api_error(StatusCode::FORBIDDEN, "service_worker_unsupported");
    }
    let websocket = header_has_token(headers, header::UPGRADE, "websocket")
        && header_has_token(headers, header::CONNECTION, "upgrade");
    let origin_required = websocket || !matches!(*request.method(), Method::GET | Method::HEAD);
    if headers
        .get_all("sec-fetch-site")
        .iter()
        .any(|value| !matches!(value.as_bytes(), b"same-origin" | b"none"))
        || ((origin_required || headers.contains_key(header::ORIGIN))
            && !origin_is_valid(&state, headers))
    {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    if request.method() == Method::CONNECT
        || (headers.contains_key(header::UPGRADE)
            && (!websocket
                || request.method() != Method::GET
                || request.version() != Version::HTTP_11))
    {
        return api_error(StatusCode::BAD_REQUEST, "unsupported_upgrade");
    }

    let prefix = format!("/port/{port}");
    let query = request
        .uri()
        .query()
        .map(|query| format!("?{query}"))
        .unwrap_or_default();
    if request.uri().path() == prefix {
        let mut response = StatusCode::TEMPORARY_REDIRECT.into_response();
        response.headers_mut().insert(
            header::LOCATION,
            format!("{prefix}/{query}").parse().unwrap(),
        );
        return response;
    }

    let target: PathAndQuery = format!("/{suffix}{query}")
        .parse()
        .expect("path and query from request URI");
    let authority = format!("127.0.0.1:{port}");
    let upstream_url = Url::parse(&format!("http://{authority}{target}")).ok();
    let browser_upgrade = websocket.then(|| hyper::upgrade::on(&mut request));

    *request.uri_mut() = Uri::from(target);
    *request.version_mut() = Version::HTTP_11;
    let headers = request.headers_mut();
    strip_hop_headers(headers);
    headers.remove(header::COOKIE);
    headers.remove(header::REFERER);
    headers.remove(header::FORWARDED);
    let forwarded = headers
        .keys()
        .filter(|name| name.as_str().starts_with("x-forwarded-"))
        .cloned()
        .collect::<Vec<_>>();
    for name in forwarded {
        headers.remove(name);
    }
    headers.insert(header::HOST, authority.parse().unwrap());
    headers.insert(
        "x-forwarded-host",
        state.config.origin.authority().parse().unwrap(),
    );
    headers.insert(
        "x-forwarded-proto",
        state.config.origin.scheme().parse().unwrap(),
    );
    headers.insert("x-forwarded-prefix", prefix.parse().unwrap());
    if websocket {
        set_websocket_headers(headers);
    } else {
        headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }

    let upstream_approval = approval.clone();
    let response = tokio::select! {
        biased;
        _ = approval.changed() => return api_error(StatusCode::NOT_FOUND, "port_not_forwarded"),
        result = timeout(Duration::from_secs(60), send_to_loopback(port, request, upstream_approval, state.clone(), session)) => {
            match result {
                Ok(Ok(response)) => response,
                Ok(Err(error)) => {
                    tracing::debug!(%port, %error, "port forward failed");
                    return api_error(StatusCode::BAD_GATEWAY, "forward_target_unavailable");
                }
                Err(_) => return api_error(StatusCode::GATEWAY_TIMEOUT, "forward_target_timeout"),
            }
        }
    };
    let mut response = response.map(Body::new);

    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let Some(browser_upgrade) = browser_upgrade else {
            return api_error(StatusCode::BAD_GATEWAY, "unexpected_upstream_upgrade");
        };
        if !header_has_token(response.headers(), header::UPGRADE, "websocket")
            || !header_has_token(response.headers(), header::CONNECTION, "upgrade")
        {
            return api_error(StatusCode::BAD_GATEWAY, "unexpected_upstream_upgrade");
        }
        let upstream_upgrade = hyper::upgrade::on(&mut response);
        tokio::spawn(relay_websocket(
            state.clone(),
            session,
            approval,
            browser_upgrade,
            upstream_upgrade,
        ));
    }

    let upgraded = response.status() == StatusCode::SWITCHING_PROTOCOLS;
    let headers = response.headers_mut();
    strip_hop_headers(headers);
    if upgraded {
        set_websocket_headers(headers);
    }
    for name in [
        "set-cookie",
        "clear-site-data",
        "service-worker-allowed",
        "strict-transport-security",
        "alt-svc",
    ] {
        headers.remove(name);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Some(upstream_url) = upstream_url {
        rewrite_location(headers, &upstream_url, &state.config.origin, &prefix);
    }
    response
}

async fn send_to_loopback(
    port: NonZeroU16,
    request: Request,
    mut approval: watch::Receiver<()>,
    state: SharedState,
    session: [u8; 32],
) -> Result<hyper::Response<hyper::body::Incoming>, Box<dyn std::error::Error + Send + Sync>> {
    let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port.get())).await?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        tokio::select! {
            _ = approval.changed() => {}
            _ = wait_for_session_end(&state, &session) => {}
            _ = connection.with_upgrades() => {}
        }
    });
    Ok(sender.send_request(request).await?)
}

async fn wait_for_session_end(state: &SharedState, session: &[u8; 32]) {
    #[cfg(test)]
    let period = Duration::from_millis(50);
    #[cfg(not(test))]
    let period = Duration::from_secs(15);
    let mut tick = interval(period);
    loop {
        tick.tick().await;
        if !session_is_active(state, session).await {
            return;
        }
    }
}

async fn relay_websocket(
    state: SharedState,
    session: [u8; 32],
    mut approval: watch::Receiver<()>,
    browser: OnUpgrade,
    upstream: OnUpgrade,
) {
    let relay = async {
        if let Ok(Ok((browser, upstream))) = timeout(Duration::from_secs(10), async {
            tokio::try_join!(browser, upstream)
        })
        .await
        {
            let _ =
                copy_bidirectional(&mut TokioIo::new(browser), &mut TokioIo::new(upstream)).await;
        }
    };
    tokio::select! {
        _ = approval.changed() => {}
        _ = wait_for_session_end(&state, &session) => {}
        _ = relay => {}
    }
}

fn header_has_token(headers: &HeaderMap, name: HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| {
            value
                .split(',')
                .any(|value| value.trim().eq_ignore_ascii_case(token))
        })
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let names = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|value| HeaderName::from_bytes(value.trim().as_bytes()).ok())
        .collect::<Vec<_>>();
    for name in names {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

fn set_websocket_headers(headers: &mut HeaderMap) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
}

fn rewrite_location(headers: &mut HeaderMap, upstream: &Url, public: &Url, prefix: &str) {
    let Some(target) = headers
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| upstream.join(value).ok())
    else {
        return;
    };
    let on_public_origin = target.origin() == public.origin();
    if target.origin() != upstream.origin() && !on_public_origin {
        return;
    }
    let tail = &target[url::Position::BeforePath..];
    // Prefix-aware apps can return a root-relative Location using X-Forwarded-Prefix.
    let location = if target.path() == prefix
        || target
            .path()
            .strip_prefix(prefix)
            .is_some_and(|path| path.starts_with('/'))
    {
        tail.to_owned()
    } else {
        format!("{prefix}{tail}")
    };
    if let Ok(value) = HeaderValue::from_str(&location) {
        headers.insert(header::LOCATION, value);
    }
}

#[cfg(test)]
mod tests {
    use axum::extract::{OriginalUri, WebSocketUpgrade, ws::Message};
    use bytes::Bytes;
    use futures_util::{StreamExt, stream};
    use http_body_util::BodyExt;
    use tempfile::tempdir;
    use tokio::net::TcpListener;
    use tokio_tungstenite::{connect_async, tungstenite::client::IntoClientRequest};
    use tower::ServiceExt;

    use super::*;
    use crate::{
        AppState, SESSION_COOKIE, build_router, config::Config, issue_session,
        store::PersistentState,
    };

    #[test]
    fn redirect_prefix_is_applied_once_at_a_path_boundary() {
        let upstream = Url::parse("http://127.0.0.1:3000/account/").unwrap();
        let public = Url::parse("https://hub.example/").unwrap();
        for (input, expected) in [
            ("/port/3000/login?next=a#b", "/port/3000/login?next=a#b"),
            ("/port/30001", "/port/3000/port/30001"),
            ("../login", "/port/3000/login"),
            ("https://hub.example/port/3000", "/port/3000"),
            ("https://external.example/", "https://external.example/"),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::LOCATION, input.parse().unwrap());
            rewrite_location(&mut headers, &upstream, &public, "/port/3000");
            assert_eq!(headers[header::LOCATION], expected);
        }
    }

    #[tokio::test]
    async fn port_approval_updates_live_http_and_websocket_routes() {
        let local = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = local.local_addr().unwrap().port();
        let target = Router::new()
            .route(
                "/nested/{value}",
                any(
                    |OriginalUri(uri): OriginalUri, headers: HeaderMap, body: String| async move {
                        assert_eq!(uri.to_string(), "/nested/a%2Fb?value=x%26y");
                        assert_eq!(headers["x-forwarded-host"], "localhost:4173");
                        assert!(headers.get("x-forwarded-for").is_none());
                        assert!(headers.get(header::COOKIE).is_none());
                        (
                            StatusCode::CREATED,
                            [
                                (header::LOCATION, "/nested/next"),
                                (header::SET_COOKIE, "app_cookie=value"),
                            ],
                            body,
                        )
                    },
                ),
            )
            .route(
                "/events",
                get(|| async {
                    Body::from_stream(
                        stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(b"event"))])
                            .chain(stream::pending()),
                    )
                }),
            )
            .route(
                "/ws",
                get(|ws: WebSocketUpgrade| async {
                    ws.on_upgrade(|mut socket| async move {
                        let _ = socket.send(Message::Text("ready".into())).await;
                        let _ = socket.recv().await;
                    })
                }),
            );
        let target_task = tokio::spawn(async move { axum::serve(local, target).await.unwrap() });

        let dir = tempdir().unwrap();
        let path = dir.path().join("state.json");
        let config = Config::parse([
            "--origin".to_owned(),
            "http://localhost:4173".to_owned(),
            "--state".to_owned(),
            path.to_str().unwrap().to_owned(),
        ])
        .unwrap()
        .unwrap();
        let (state, _) =
            AppState::new(config, PersistentState::load_or_create(&path).unwrap()).unwrap();
        let token = issue_session(&state, &HeaderMap::new(), vec![1]).await;
        let cookie = format!("{SESSION_COOKIE}={token}");
        let app = build_router(state.clone());
        let manage_url = format!("/api/ports/{port}");
        let forward_url = format!("/port/{port}");
        let request = |method, uri: &str, authenticated: bool, origin: Option<&str>, body| {
            let mut builder = Request::builder().method(method).uri(uri);
            if authenticated {
                builder = builder.header(header::COOKIE, &cookie);
            }
            if let Some(origin) = origin {
                builder = builder.header(header::ORIGIN, origin);
            }
            app.clone().oneshot(builder.body(Body::from(body)).unwrap())
        };
        let origin = "http://localhost:4173";

        assert_eq!(
            request(Method::GET, &forward_url, false, None, "")
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request(Method::GET, &forward_url, true, None, "")
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            request(
                Method::PUT,
                &manage_url,
                true,
                Some("http://foreign.test"),
                ""
            )
            .await
            .unwrap()
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            request(Method::PUT, &manage_url, true, Some(origin), "")
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
        assert!(
            PersistentState::load_or_create(&path)
                .unwrap()
                .forward_ports
                .contains(&NonZeroU16::new(port).unwrap())
        );

        for (name, value) in [
            ("service-worker", "script"),
            ("sec-fetch-dest", "serviceworker"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::get(format!("{forward_url}/worker.js"))
                        .header(header::COOKIE, &cookie)
                        .header(name, value)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }

        let redirect = request(Method::GET, &format!("{forward_url}?x=1"), true, None, "")
            .await
            .unwrap();
        assert_eq!(redirect.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            redirect.headers()[header::LOCATION],
            format!("{forward_url}/?x=1")
        );

        let http_url = format!("{forward_url}/nested/a%2Fb?value=x%26y");
        let proxied = app
            .clone()
            .oneshot(
                Request::post(http_url)
                    .header(header::COOKIE, &cookie)
                    .header(header::ORIGIN, origin)
                    .header("x-forwarded-for", "spoofed")
                    .body(Body::from("request body"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(proxied.status(), StatusCode::CREATED);
        assert_eq!(
            proxied.headers()[header::LOCATION],
            format!("{forward_url}/nested/next")
        );
        assert_eq!(proxied.headers()[header::CACHE_CONTROL], "no-store");
        assert!(proxied.headers().get(header::SET_COOKIE).is_none());
        assert_eq!(
            proxied.into_body().collect().await.unwrap().to_bytes(),
            "request body"
        );

        // A second session can end while the approval and first session remain live.
        let token = issue_session(&state, &HeaderMap::new(), vec![1]).await;
        let mut logged_out = app
            .clone()
            .oneshot(
                Request::get(format!("{forward_url}/events"))
                    .header(header::COOKIE, format!("{SESSION_COOKIE}={token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .into_body();
        assert_eq!(
            logged_out
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap(),
            "event"
        );
        state
            .sessions
            .lock()
            .await
            .remove(&crate::token_hash(&token));
        let end = timeout(Duration::from_secs(5), logged_out.frame())
            .await
            .unwrap();
        assert!(end.is_none() || end.unwrap().is_err());

        let browser = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = browser.local_addr().unwrap();
        let browser_app = app.clone();
        let browser_task =
            tokio::spawn(async move { axum::serve(browser, browser_app).await.unwrap() });
        let mut ws_request = format!("ws://{address}{forward_url}/ws")
            .into_client_request()
            .unwrap();
        ws_request
            .headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
        ws_request
            .headers_mut()
            .insert(header::ORIGIN, origin.parse().unwrap());
        let (mut socket, _) = timeout(Duration::from_secs(5), connect_async(ws_request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(5), socket.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .into_text()
                .unwrap(),
            "ready"
        );

        let mut events = request(
            Method::GET,
            &format!("{forward_url}/events"),
            true,
            None,
            "",
        )
        .await
        .unwrap()
        .into_body();
        let first = timeout(Duration::from_secs(5), events.frame())
            .await
            .unwrap();
        assert_eq!(first.unwrap().unwrap().into_data().unwrap(), "event");

        // An older session can revoke a port but cannot reapprove it.
        for session in state.sessions.lock().await.values_mut() {
            session.authenticated_at -= crate::FRESH_AUTH_WINDOW + Duration::from_secs(1);
        }
        assert_eq!(
            request(Method::DELETE, &manage_url, true, Some(origin), "")
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            request(Method::PUT, &manage_url, true, Some(origin), "")
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let after_remove = timeout(Duration::from_secs(5), socket.next())
            .await
            .unwrap();
        assert!(after_remove.is_none() || after_remove.unwrap().is_err());
        let after_remove = timeout(Duration::from_secs(5), events.frame())
            .await
            .unwrap();
        assert!(after_remove.is_none() || after_remove.unwrap().is_err());
        assert_eq!(
            request(Method::GET, &forward_url, true, None, "")
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert!(
            PersistentState::load_or_create(&path)
                .unwrap()
                .forward_ports
                .is_empty()
        );

        browser_task.abort();
        target_task.abort();
    }
}
