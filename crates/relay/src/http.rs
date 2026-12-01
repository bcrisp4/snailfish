//! The HTTP edge: parsing, timeouts, the body limit and the concurrency
//! limit. Each handler makes exactly one `spawn_blocking` call into the
//! synchronous core.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{HeaderName, HeaderValue, Request as HttpRequest, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response as HttpResponse;
use http_body_util::LengthLimitError;
use snailfish_protocol::request::TIME_HEADER;
use tower::limit::ConcurrencyLimitLayer;
use tracing::Instrument as _;

use crate::core::{Relay, Request, Response, system_time};

/// The most requests that the relay handles at once.
pub const MAX_CONCURRENT: usize = 64;
/// The time limit of one request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

fn respond(r: Response) -> HttpResponse {
    crate::metrics::record_status(r.status);
    let status = StatusCode::from_u16(r.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut out = HttpResponse::new(Body::from(r.body));
    *out.status_mut() = status;
    out.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(r.content_type),
    );
    out.headers_mut().insert(
        HeaderName::from_static(TIME_HEADER),
        HeaderValue::from(r.time),
    );
    for (n, v) in r.headers {
        if let (Ok(n), Ok(v)) = (HeaderName::try_from(n), HeaderValue::try_from(v)) {
            out.headers_mut().append(n, v);
        }
    }
    out
}

/// The token bucket of each IP address on the routes of `PROTOCOL.md`
/// 12.6: 120 requests, filled at 2 requests each second.
pub struct RateLimit {
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
}

/// The size of each bucket.
pub const BURST: f64 = 120.0;
/// The requests that each bucket gains in one second.
pub const RATE: f64 = 2.0;
/// The most addresses that the limiter keeps. Above it, the limiter drops
/// each full bucket, so memory stays bounded.
const MAX_BUCKETS: usize = 100_000;

impl Default for RateLimit {
    fn default() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }
}

impl RateLimit {
    /// Take one token for `ip` at `now`. False if the bucket is empty.
    pub fn allow(&self, ip: IpAddr, now: Instant) -> bool {
        // A poisoned lock fails open: the limit protects availability, and
        // each limited route has its own checks.
        let Ok(mut m) = self.buckets.lock() else {
            return true;
        };
        if m.len() >= MAX_BUCKETS {
            m.retain(|_, (t, last)| {
                *t + now.saturating_duration_since(*last).as_secs_f64() * RATE < BURST
            });
        }
        let (tokens, last) = m.entry(ip).or_insert((BURST, now));
        let filled =
            (*tokens + now.saturating_duration_since(*last).as_secs_f64() * RATE).min(BURST);
        *last = now;
        if filled >= 1.0 {
            *tokens = filled - 1.0;
            true
        } else {
            *tokens = filled;
            false
        }
    }
}

/// The bucket of a peer address (12.6): an IPv4 address, or the /64 prefix of
/// an IPv6 address. One IPv6 host usually has a whole /64, so a bucket for
/// each address would let it pick a new bucket for each request.
fn bucket(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(std::net::Ipv6Addr::from(
                u128::from(v6) & !u128::from(u64::MAX),
            )),
        },
    }
}

/// True for a route of `PROTOCOL.md` 12.6.
fn limited(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        (
            "POST",
            "/v1/setup/token"
                | "/u/signin/start"
                | "/u/signin/finish"
                | "/u/invite/start"
                | "/u/invite/finish"
        )
    ) || (matches!(method, "GET" | "POST") && path.starts_with("/v1/e/"))
}

/// The client address of the rate limit (12.6). Only a peer that
/// `--trusted-proxy` lists can name another address, in the last entry of
/// its last `X-Forwarded-For` header, because a client can send the header
/// itself.
fn client_ip<'a>(
    peer: IpAddr,
    trusted: &[IpAddr],
    forwarded: impl Iterator<Item = &'a str>,
) -> IpAddr {
    let peer = peer.to_canonical();
    if !trusted.iter().any(|t| t.to_canonical() == peer) {
        return peer;
    }
    forwarded
        .last()
        .and_then(|v| v.rsplit(',').next())
        .and_then(|a| a.trim().parse::<IpAddr>().ok())
        .map_or(peer, |a| a.to_canonical())
}

async fn handler(relay: Relay, limit: Arc<RateLimit>, req: HttpRequest<Body>) -> HttpResponse {
    if limited(req.method().as_str(), req.uri().path()) {
        let peer = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |c| c.0.ip());
        let ip = bucket(client_ip(
            peer,
            &relay.config().trusted_proxies,
            req.headers()
                .get_all("x-forwarded-for")
                .iter()
                .filter_map(|v| v.to_str().ok()),
        ));
        if !limit.allow(ip, Instant::now()) {
            return respond(Response::error(
                429,
                "rate_limited",
                "too many requests from this address",
                (relay.config().clock)(),
            ));
        }
    }
    // The core checks the exact limit of each route. The repair routes
    // accept the allowance of PROTOCOL.md 10.9 on top of max_request_bytes.
    let max = usize::try_from(
        relay
            .config()
            .limits
            .max_request_bytes
            .saturating_add(crate::core::REPAIR_ALLOWANCE),
    )
    .unwrap_or(usize::MAX);
    let (parts, body) = req.into_parts();
    let body = match to_bytes(body, max).await {
        Ok(b) => b,
        Err(e) => {
            let now = (relay.config().clock)();
            let too_large =
                std::iter::successors(Some(&e as &dyn std::error::Error), |e| e.source())
                    .any(<dyn std::error::Error>::is::<LengthLimitError>);
            return respond(if too_large {
                Response::error(413, "too_large", "the body is too large", now)
            } else {
                Response::error(400, "bad_request", "the body could not be read", now)
            });
        }
    };
    let headers = parts
        .headers
        .iter()
        .map(|(n, v)| {
            (
                n.as_str().to_owned(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    let request = Request {
        method: parts.method.as_str().to_owned(),
        path: parts.uri.path().to_owned(),
        query: parts.uri.query().unwrap_or("").to_owned(),
        headers,
        body: body.to_vec(),
    };
    let core = relay.clone();
    // The blocking thread gets the request span and the subscriber, so the
    // events of the core carry the route.
    let span = tracing::Span::current();
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let work = move || {
        tracing::dispatcher::with_default(&dispatch, || span.in_scope(|| core.handle(&request)))
    };
    match tokio::task::spawn_blocking(work).await {
        Ok(r) => respond(r),
        Err(e) => {
            tracing::error!(error = %e, "the request task failed");
            respond(Response::error(
                500,
                "internal",
                "the relay failed",
                system_time(),
            ))
        }
    }
}

/// The path with each ID replaced by `{id}`. A tenant handle is a routing
/// credential, so a path must not reach a log as it is (DESIGN.md
/// "Logging"). A segment after `t`, `s`, `e` or `enroll` is an ID, and so
/// is each segment that is not a plain lowercase word.
fn route(path: &str) -> String {
    let mut prev = "";
    path.split('/')
        .map(|seg| {
            let id = matches!(prev, "t" | "s" | "e" | "enroll")
                || !seg.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'
                });
            prev = seg;
            if id { "{id}" } else { seg }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Run each request in a span with its method and route pattern, and log
/// its status and duration at `debug`.
async fn trace_request(req: HttpRequest<Body>, next: Next) -> HttpResponse {
    let span = tracing::info_span!(
        "request",
        method = %req.method(),
        route = %route(req.uri().path()),
    );
    let start = Instant::now();
    let resp = next.run(req).instrument(span.clone()).await;
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    span.in_scope(|| {
        tracing::debug!(status = resp.status().as_u16(), duration_ms, "request done");
    });
    resp
}

/// The time limit covers the wait for a concurrency slot and the body read.
/// A core call that runs past it still finishes, and its transaction can
/// commit. The engine then sees the result at its next fetch ([DLV-8]).
async fn time_limit(relay: Relay, req: HttpRequest<Body>, next: Next) -> HttpResponse {
    match tokio::time::timeout(REQUEST_TIMEOUT, next.run(req)).await {
        Ok(r) => r,
        Err(_) => respond(Response::error(
            408,
            "timeout",
            "the request took too long",
            (relay.config().clock)(),
        )),
    }
}

/// The router of the relay.
pub fn router(relay: Relay) -> Router {
    let limit = relay.clone();
    let rate = Arc::new(RateLimit::default());
    Router::new()
        .fallback(move |req: HttpRequest<Body>| handler(relay.clone(), rate.clone(), req))
        .layer(ConcurrencyLimitLayer::new(MAX_CONCURRENT))
        .layer(middleware::from_fn(move |req, next| {
            time_limit(limit.clone(), req, next)
        }))
        .layer(middleware::from_fn(trace_request))
}

/// The router of the metrics listener (`--metrics-listen`): `GET /metrics`
/// in the Prometheus text format, and 404 for each other request. It is a
/// separate listener, so the public port never serves the metrics
/// (DESIGN.md "Monitoring and alerting").
pub fn metrics_router(relay: Relay) -> Router {
    Router::new().fallback(move |req: HttpRequest<Body>| metrics(relay.clone(), req))
}

async fn metrics(relay: Relay, req: HttpRequest<Body>) -> HttpResponse {
    let text = |status: StatusCode, body: String| {
        let mut out = HttpResponse::new(Body::from(body));
        *out.status_mut() = status;
        out.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        );
        out
    };
    if req.method() != axum::http::Method::GET || req.uri().path() != "/metrics" {
        return text(StatusCode::NOT_FOUND, "not found\n".into());
    }
    let failed = || {
        text(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the metrics failed\n".into(),
        )
    };
    match tokio::task::spawn_blocking(move || relay.metrics_text()).await {
        Ok(Ok(body)) => text(StatusCode::OK, body),
        Ok(Err(e)) => {
            tracing::error!(error = %e, "the metrics scrape failed");
            failed()
        }
        Err(e) => {
            tracing::error!(error = %e, "the metrics task failed");
            failed()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_takes_120_then_refills_at_2_each_second() {
        // PROTOCOL.md 12.6: the exact burst and refill.
        let l = RateLimit::default();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let t0 = Instant::now();
        for _ in 0..120 {
            assert!(l.allow(ip, t0));
        }
        assert!(!l.allow(ip, t0));
        assert!(!l.allow(ip, t0 + Duration::from_millis(400)));
        assert!(l.allow(ip, t0 + Duration::from_millis(500)));
        assert!(!l.allow(ip, t0 + Duration::from_millis(500)));
        // Another address has its own bucket.
        assert!(l.allow("192.0.2.2".parse().unwrap(), t0));
    }

    /// DESIGN.md "Logging": without this, each request event would hold
    /// the tenant handle, a routing credential.
    #[test]
    fn route_replaces_each_id() {
        for (path, want) in [
            ("/v1/health", "/v1/health"),
            (
                "/v1/t/t_abc/s/l_00ff/device-status",
                "/v1/t/{id}/s/{id}/device-status",
            ),
            // A handle that looks like a word is still an ID.
            (
                "/v1/t/abc/s/def/enroll/ghi",
                "/v1/t/{id}/s/{id}/enroll/{id}",
            ),
            ("/v1/e/xyz", "/v1/e/{id}"),
            ("/u/app.js", "/u/app.js"),
            ("/x/Secret_Token/y", "/x/{id}/y"),
        ] {
            assert_eq!(route(path), want, "{path}");
        }
    }

    #[test]
    fn full_map_drops_only_full_buckets() {
        // Memory stays bounded: at MAX_BUCKETS addresses, the limiter drops
        // each bucket that is full again, and keeps each partly used one.
        let l = RateLimit::default();
        let t0 = Instant::now();
        let ip = |n: u32| IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n));
        for (n, take) in [(0, 120), (1, 3), (2, 2)] {
            for _ in 0..take {
                assert!(l.allow(ip(n), t0));
            }
        }
        for n in 3..u32::try_from(MAX_BUCKETS).unwrap() {
            assert!(l.allow(ip(n), t0));
        }
        // One second later: 0 + 2, 117 + 2 and 118 + 2 tokens, and 119 + 2
        // for each other address.
        let late = ip(u32::try_from(MAX_BUCKETS).unwrap());
        assert!(l.allow(late, t0 + Duration::from_secs(1)));
        let m = l.buckets.lock().unwrap();
        let mut kept: Vec<IpAddr> = m.keys().copied().collect();
        kept.sort();
        assert_eq!(kept, vec![ip(0), ip(1), late]);
    }

    #[test]
    fn forwarded_address_counts_only_from_a_trusted_proxy() {
        // 12.6: behind `tailscale serve` every client connects from the
        // proxy. A listed proxy names the client. Any other peer cannot,
        // or a client would pick a new bucket for each request.
        let proxy: IpAddr = "127.0.0.1".parse().unwrap();
        let client: IpAddr = "100.64.1.2".parse().unwrap();
        let other: IpAddr = "100.64.9.9".parse().unwrap();
        let hdr = ["1.1.1.1, 100.64.1.2"];
        assert_eq!(client_ip(proxy, &[proxy], hdr.into_iter()), client);
        assert_eq!(client_ip(other, &[proxy], hdr.into_iter()), other);
        assert_eq!(client_ip(proxy, &[], hdr.into_iter()), proxy);
        assert_eq!(client_ip(proxy, &[proxy], ["junk"].into_iter()), proxy);
        assert_eq!(client_ip(proxy, &[proxy], std::iter::empty()), proxy);
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(client_ip(mapped, &[proxy], hdr.into_iter()), client);
        // An IPv4-mapped client is an IPv4 client, not one /64 of IPv6.
        assert_eq!(
            client_ip(proxy, &[proxy], ["::ffff:100.64.1.2"].into_iter()),
            client
        );
    }

    #[test]
    fn ipv6_addresses_share_the_bucket_of_their_64() {
        // 12.6: a host that rotates addresses inside its /64 gets no new
        // bucket. A mapped IPv4 address is that IPv4 address.
        let ip = |s: &str| bucket(s.parse().unwrap());
        assert_eq!(
            ip("2001:db8:1:2::1"),
            ip("2001:db8:1:2:ffff:ffff:ffff:ffff")
        );
        assert_ne!(ip("2001:db8:1:2::1"), ip("2001:db8:1:3::1"));
        assert_eq!(ip("::ffff:192.0.2.1"), ip("192.0.2.1"));
        assert_ne!(ip("192.0.2.1"), ip("192.0.2.2"));
        let l = RateLimit::default();
        let t0 = Instant::now();
        for n in 0..120_u16 {
            let a = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, n);
            assert!(l.allow(bucket(IpAddr::V6(a)), t0));
        }
        let next = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 9, 9, 9, 9);
        assert!(!l.allow(bucket(IpAddr::V6(next)), t0));
    }

    #[test]
    fn limited_routes() {
        for (m, p) in [
            ("GET", "/v1/e/e_00"),
            ("POST", "/v1/e/e_00"),
            ("POST", "/v1/setup/token"),
            ("POST", "/u/signin/start"),
            ("POST", "/u/signin/finish"),
            ("POST", "/u/invite/start"),
            ("POST", "/u/invite/finish"),
        ] {
            assert!(limited(m, p), "{m} {p}");
        }
        for (m, p) in [
            ("GET", "/v1/info"),
            ("POST", "/u/groups"),
            ("GET", "/u/"),
            ("PUT", "/v1/e/x"),
        ] {
            assert!(!limited(m, p), "{m} {p}");
        }
    }
}
