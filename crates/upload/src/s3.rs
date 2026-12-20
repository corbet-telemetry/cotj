//! An S3-compatible store over HTTP with Signature V4: PUT, GET, list and list-versions. Path-style
//! addressing (`<endpoint>/<bucket>/<prefix>/<key>`), which MinIO and most compatible stores take.
//!
//! The bucket must have versioning and, for the evidence, a compliance-mode retention lock (cut 3,
//! Open 3). This client never sets or removes a lock and never deletes anything: it has no
//! delete operation.

use crate::limits::Limits;
use crate::sigv4::{self, Request};
use crate::store::{ObjectStore, StoreError};

/// Where and as whom.
///
/// `Debug` is written by hand: the access key and the secret key print as `<redacted>`, so a
/// `{:?}` of a config (in a log line, a panic message, a test failure) never carries them.
#[derive(Clone)]
pub struct S3Config {
    /// `http://host:port` or `https://host`, no trailing slash.
    pub endpoint: String,
    /// The bucket.
    pub bucket: String,
    /// The log's prefix inside the bucket, no leading or trailing slash (may be empty).
    pub prefix: String,
    /// The signing region (MinIO accepts `us-east-1`).
    pub region: String,
    /// The access key.
    pub access_key: String,
    /// The secret key.
    pub secret_key: String,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("region", &self.region)
            .field("access_key", &"<redacted>")
            .field("secret_key", &"<redacted>")
            .finish()
    }
}

/// A store in one bucket under one prefix.
pub struct S3Store {
    cfg: S3Config,
    agent: ureq::Agent,
}

impl S3Store {
    /// The ureq timeouts this store's agent runs with — the connect bound (resolve and
    /// connect) and the per-read/per-write stall bound — for tests that assert the agent
    /// carries them. No DNS lookup is made.
    pub fn timeouts(&self) -> ureq::config::Timeouts {
        self.agent.config().timeouts()
    }
}

/// An HTTP answer.
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The body.
    pub body: Vec<u8>,
}

/// The longest answer body read: the largest entry bundle is 256 entries of 65535 bytes.
const MAX_BODY: u64 = 64 * 1024 * 1024;

impl S3Store {
    /// A store for `cfg`, with the default bounds ([`Limits::default`]): a connect bound and
    /// a stall bound, and no total timeout (a total would cap the size of a large object; the
    /// stall bound resets with every byte — see [`crate::limits`]).
    pub fn new(cfg: S3Config) -> S3Store {
        Self::with_limits(cfg, Limits::default())
    }

    /// A store for `cfg` with explicit `limits` (tests use short bounds).
    pub fn with_limits(cfg: S3Config, limits: Limits) -> S3Store {
        // ureq 3.6: `timeout_resolve` caps local target-hostname resolution and
        // `timeout_connect` caps connection establishment (resolving a proxy host, trying
        // the resolved addresses, TLS handshake) as one budget; the two are separate phases
        // (`timeout_connect` starts after local resolution), so "connect 5 s" needs both or
        // a slow DNS lookup is unbounded. Both carry the connect bound.
        // `timeout_per_read`/`timeout_per_write` cap each transport read/write and restart
        // for the next: applied at the TCP transport they set SO_RCVTIMEO/SO_SNDTIMEO on
        // the socket (`set_read_timeout`/`set_write_timeout` in ureq's `TcpTransport`), so
        // the deadline resets with every byte moved — a stall bound, not a size cap. No
        // global/per-call/per-phase total is set.
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_resolve(Some(limits.connect_timeout))
            .timeout_connect(Some(limits.connect_timeout))
            .timeout_per_read(Some(limits.stall_timeout))
            .timeout_per_write(Some(limits.stall_timeout))
            .build()
            .into();
        S3Store { cfg, agent }
    }

    fn full_key(&self, key: &str) -> String {
        if self.cfg.prefix.is_empty() {
            key.to_string()
        } else {
            format!("{}/{key}", self.cfg.prefix)
        }
    }

    /// One signed request. `key` is relative to the log root; `None` addresses the bucket itself.
    /// An error status is an `Ok` response: the caller decides.
    pub fn request(
        &self,
        method: &str,
        key: Option<&str>,
        query: &[(String, String)],
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<Response, StoreError> {
        let path = match key {
            Some(k) => format!("/{}/{}", self.cfg.bucket, self.full_key(k)),
            None => format!("/{}", self.cfg.bucket),
        };
        let host = self
            .cfg
            .endpoint
            .split_once("://")
            .map_or(self.cfg.endpoint.as_str(), |(_, h)| h)
            .to_string();
        let payload_hash = sigv4::sha256_hex(body);
        let amz_date = sigv4::now_amz_date();
        let auth = sigv4::authorization(
            &Request {
                method,
                path: &path,
                query,
                host: &host,
                headers,
                payload_hash: &payload_hash,
                amz_date: &amz_date,
            },
            &self.cfg.access_key,
            &self.cfg.secret_key,
            &self.cfg.region,
            "s3",
        );
        let mut url = format!("{}{}", self.cfg.endpoint, sigv4::uri_encode(&path, true));
        if !query.is_empty() {
            let q: Vec<String> = query
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        sigv4::uri_encode(k, false),
                        sigv4::uri_encode(v, false)
                    )
                })
                .collect();
            url.push('?');
            url.push_str(&q.join("&"));
        }
        let mut builder = ureq::http::Request::builder()
            .method(method)
            .uri(&url)
            .header("x-amz-content-sha256", &payload_hash)
            .header("x-amz-date", &amz_date)
            .header("authorization", &auth);
        for (k, v) in headers {
            builder = builder.header(k.as_str(), v.as_str());
        }
        let request = builder
            .body(body)
            .map_err(|e| StoreError::Transport(e.to_string()))?;
        let response = self
            .agent
            .run(request)
            .map_err(|e| StoreError::Transport(e.to_string()))?;
        let status = response.status().as_u16();
        let body = response
            .into_body()
            .with_config()
            .limit(MAX_BODY)
            .read_to_vec()
            .map_err(|e| StoreError::Transport(e.to_string()))?;
        Ok(Response { status, body })
    }

    fn expect(op: &str, r: Response, ok: &[u16]) -> Result<Response, StoreError> {
        if ok.contains(&r.status) {
            Ok(r)
        } else {
            Err(StoreError::Status {
                op: op.to_string(),
                status: r.status,
                body: String::from_utf8_lossy(&r.body).chars().take(300).collect(),
            })
        }
    }

    fn q(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    /// The listing behind `list` and `list_after`: keys under `prefix`, optionally only those
    /// after `start_after` (S3 `start-after`).
    fn list_from(
        &self,
        prefix: &str,
        start_after: Option<&str>,
    ) -> Result<Vec<String>, StoreError> {
        let full = self.full_key(prefix);
        let strip = if self.cfg.prefix.is_empty() {
            String::new()
        } else {
            format!("{}/", self.cfg.prefix)
        };
        let mut out = Vec::new();
        let mut token = String::new();
        loop {
            let mut query = Self::q(&[("list-type", "2"), ("prefix", &full)]);
            if let Some(after) = start_after {
                query.push(("start-after".into(), self.full_key(after)));
            }
            if !token.is_empty() {
                query.push(("continuation-token".into(), token.clone()));
            }
            let r = Self::expect("list", self.request("GET", None, &query, &[], &[])?, &[200])?;
            let text = String::from_utf8(r.body).map_err(|e| StoreError::Answer(e.to_string()))?;
            let doc =
                roxmltree::Document::parse(&text).map_err(|e| StoreError::Answer(e.to_string()))?;
            let root = doc.root_element();
            for c in root
                .children()
                .filter(|c| c.is_element() && c.tag_name().name() == "Contents")
            {
                let key = c
                    .children()
                    .find(|k| k.is_element() && k.tag_name().name() == "Key")
                    .and_then(|k| k.text())
                    .ok_or_else(|| StoreError::Answer("Contents without Key".into()))?;
                out.push(key.strip_prefix(&strip).unwrap_or(key).to_string());
            }
            let find = |name: &str| {
                root.children()
                    .find(|c| c.is_element() && c.tag_name().name() == name)
                    .and_then(|c| c.text())
                    .map(str::to_string)
            };
            if find("IsTruncated").as_deref() == Some("true") {
                token = find("NextContinuationToken")
                    .ok_or_else(|| StoreError::Answer("truncated list without a token".into()))?;
            } else {
                out.sort();
                return Ok(out);
            }
        }
    }

    /// Every object version under `prefix` (a path relative to the log root): key, version id,
    /// whether it is a delete marker, in the order the store gives them (newest first per key).
    fn list_versions(&self, prefix: &str) -> Result<Vec<VersionEntry>, StoreError> {
        let full = self.full_key(prefix);
        let mut out = Vec::new();
        let (mut key_marker, mut version_marker) = (String::new(), String::new());
        loop {
            let mut query = Self::q(&[("versions", ""), ("prefix", &full)]);
            if !key_marker.is_empty() {
                query.push(("key-marker".into(), key_marker.clone()));
            }
            if !version_marker.is_empty() {
                query.push(("version-id-marker".into(), version_marker.clone()));
            }
            let r = Self::expect(
                "list versions",
                self.request("GET", None, &query, &[], &[])?,
                &[200],
            )?;
            let text = String::from_utf8(r.body).map_err(|e| StoreError::Answer(e.to_string()))?;
            let doc =
                roxmltree::Document::parse(&text).map_err(|e| StoreError::Answer(e.to_string()))?;
            let root = doc.root_element();
            let child = |n: roxmltree::Node<'_, '_>, name: &str| -> Option<String> {
                n.children()
                    .find(|c| c.is_element() && c.tag_name().name() == name)
                    .and_then(|c| c.text())
                    .map(str::to_string)
            };
            for n in root.children().filter(|c| c.is_element()) {
                let marker = match n.tag_name().name() {
                    "Version" => false,
                    "DeleteMarker" => true,
                    _ => continue,
                };
                let (Some(key), Some(id)) = (child(n, "Key"), child(n, "VersionId")) else {
                    return Err(StoreError::Answer(
                        "a version without Key or VersionId".into(),
                    ));
                };
                out.push(VersionEntry {
                    key,
                    version_id: id,
                    delete_marker: marker,
                });
            }
            if child(root, "IsTruncated").as_deref() == Some("true") {
                key_marker = child(root, "NextKeyMarker").unwrap_or_default();
                version_marker = child(root, "NextVersionIdMarker").unwrap_or_default();
                if key_marker.is_empty() {
                    return Err(StoreError::Answer("truncated list without a marker".into()));
                }
            } else {
                return Ok(out);
            }
        }
    }
}

struct VersionEntry {
    key: String,
    version_id: String,
    delete_marker: bool,
}

impl ObjectStore for S3Store {
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), StoreError> {
        Self::expect(
            "put",
            self.request("PUT", Some(key), &[], &[], bytes)?,
            &[200],
        )
        .map(|_| ())
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let r = self.request("GET", Some(key), &[], &[], &[])?;
        if r.status == 404 {
            return Ok(None);
        }
        Ok(Some(Self::expect("get", r, &[200])?.body))
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        self.list_from(prefix, None)
    }

    fn list_after(&self, prefix: &str, start_after: &str) -> Result<Vec<String>, StoreError> {
        self.list_from(prefix, Some(start_after))
    }

    fn versions(&self, key: &str) -> Result<Vec<Vec<u8>>, StoreError> {
        let full = self.full_key(key);
        let mut listed: Vec<VersionEntry> = self
            .list_versions(key)?
            .into_iter()
            .filter(|v| v.key == full && !v.delete_marker)
            .collect();
        // the store lists newest first
        listed.reverse();
        let mut out = Vec::new();
        for v in listed {
            let query = Self::q(&[("versionId", &v.version_id)]);
            let r = Self::expect(
                "get version",
                self.request("GET", Some(key), &query, &[], &[])?,
                &[200],
            )?;
            out.push(r.body);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_of_a_config_never_prints_the_keys() {
        let cfg = S3Config {
            endpoint: "http://127.0.0.1:9000".into(),
            bucket: "evidence".into(),
            prefix: "cot".into(),
            region: "us-east-1".into(),
            access_key: "ACCESS-SENTINEL-AK".into(),
            secret_key: "SECRET-SENTINEL-SK".into(),
        };
        let shown = format!("{cfg:?} {cfg:#?}");
        assert!(!shown.contains("ACCESS-SENTINEL-AK"), "{shown}");
        assert!(!shown.contains("SECRET-SENTINEL-SK"), "{shown}");
        assert_eq!(shown.matches("<redacted>").count(), 4, "{shown}");
        // every other field still prints
        for field in ["http://127.0.0.1:9000", "evidence", "cot", "us-east-1"] {
            assert!(shown.contains(field), "{field} missing: {shown}");
        }
    }
}
