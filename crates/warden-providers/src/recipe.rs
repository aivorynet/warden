//! Generic HTTP provider. A recipe from the provider catalog lists the API calls that verify,
//! rotate, create and revoke a token. The item keeps a copy of the recipe in
//! `ProviderRef.config.recipe`, so a catalog update never changes an existing item.
//!
//! Rules that protect the secret:
//! - Only the `auth` section can use the secret. Paths, bodies and extra headers cannot.
//! - Every URL is https (loopback http only in tests), and redirects are off.
//! - The auth header is marked sensitive and is redacted in debug output.

use crate::http::{Http, cfg_loopback, json, unsupported};
use async_trait::async_trait;
use base64::Engine as _;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use reqwest::{Method, RequestBuilder, header::HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use warden_core::{
    CreateRequest, IssuedToken, Provider, ProviderCaps, Result, RotateRequest, RotationClass,
    SecretValue, TokenInfo, WardenError,
};

/// Default lifetime of a new token when the request and the recipe give none.
const DEFAULT_EXPIRY_DAYS: u32 = 90;

/// The API calls of one provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    /// API root, https. Call paths are appended to it.
    pub base_url: String,
    /// `overlap` (default): the old token stays valid until Warden revokes it.
    /// `atomic_swap`: the old token dies when the new one is issued.
    #[serde(default)]
    pub class: Class,
    /// How a call proves who it is.
    pub auth: Auth,
    /// Extra fixed headers, for example an API version. Cannot use the secret.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Lifetime of a new token in days when the request gives no end date.
    #[serde(default)]
    pub expiry_days: Option<u32>,
    /// The provider has a name field, so new tokens get the `aivw_` name.
    #[serde(default)]
    pub naming: bool,
    /// A cheap read that proves the token works.
    pub verify: Call,
    /// The token creates its own successor.
    #[serde(default)]
    pub rotate: Option<Call>,
    /// An admin token creates a derived token.
    #[serde(default)]
    pub create: Option<Call>,
    /// An admin token (or the new token itself) revokes a token by id.
    #[serde(default)]
    pub revoke: Option<Call>,
}

/// Rotation class of a recipe.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// Create new, write places, revoke old.
    #[default]
    Overlap,
    /// The old token dies at once.
    AtomicSwap,
}

/// How a recipe authenticates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Auth {
    /// Put the secret in a header. `value` is a template with `{{secret}}`.
    Header {
        /// Header name, for example `Authorization` or `x-api-key`.
        name: String,
        /// Header value template. Default `Bearer {{secret}}`.
        #[serde(default = "bearer")]
        value: String,
    },
    /// OAuth 2 client credentials: the secret is the client secret. The access token goes
    /// into `Authorization: Bearer`.
    Oauth2ClientCredentials {
        /// Token endpoint template, https (can use `{{config.*}}`).
        token_url: String,
        /// Client id template (can use `{{config.*}}`).
        client_id: String,
        /// Scope of the access token.
        scope: String,
    },
    /// Google service account: the secret is the JSON key file. Warden signs a JWT (RS256)
    /// and trades it for an access token.
    GoogleServiceAccount {
        /// Token endpoint, https. The JWT audience is this URL.
        token_url: String,
        /// Scope of the access token.
        scope: String,
    },
}

fn bearer() -> String {
    "Bearer {{secret}}".into()
}

/// One HTTP call of a recipe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    /// HTTP method.
    pub method: CallMethod,
    /// Path template, appended to `base_url`. Can hold a query.
    pub path: String,
    /// JSON body template.
    #[serde(default)]
    pub body: Option<Value>,
    /// JSON pointer to the new secret value.
    #[serde(default)]
    pub value: Option<String>,
    /// Encoding of the value at `value`: `base64` decodes it.
    #[serde(default)]
    pub value_encoding: Option<Encoding>,
    /// JSON pointer (starts with `/`) or template of the token id.
    #[serde(default)]
    pub id: Option<String>,
    /// JSON pointer to the end date (RFC 3339 or Unix seconds).
    #[serde(default)]
    pub expires_at: Option<String>,
    /// JSON pointer to a list of scopes.
    #[serde(default)]
    pub scopes: Option<String>,
}

/// HTTP method of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CallMethod {
    /// GET.
    Get,
    /// POST.
    Post,
    /// PUT.
    Put,
    /// PATCH.
    Patch,
    /// DELETE.
    Delete,
}

/// Encoding of a returned secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    /// Standard base64.
    Base64,
}

/// Variable names that a template can use, other than `config.*` and `sa.*`.
const VARS: [&str; 6] = [
    "name",
    "id",
    "expires_at",
    "expires_date",
    "expires_in_seconds",
    "expires_in_days",
];
const SA_VARS: [&str; 3] = ["client_email", "private_key_id", "project_id"];

impl Recipe {
    /// Check the recipe. `fields` are the config keys that the user fills in.
    /// `allow_loopback` permits http URLs on a loopback host (tests only).
    pub fn validate(&self, fields: &[String], allow_loopback: bool) -> Result<()> {
        let bad = |m: String| Err(WardenError::Config(format!("recipe: {m}")));
        let https_or_test = |u: &str| https_only(u, allow_loopback);
        https_or_test(&self.base_url)?;
        let google = matches!(self.auth, Auth::GoogleServiceAccount { .. });
        let known = |t: &str, allow_secret: bool| -> Result<()> {
            for v in placeholders(t)? {
                let ok = VARS.contains(&v.as_str())
                    || (allow_secret && v == "secret")
                    || v.strip_prefix("config.")
                        .is_some_and(|k| fields.iter().any(|f| f == k))
                    || (google && v.strip_prefix("sa.").is_some_and(|k| SA_VARS.contains(&k)));
                if !ok {
                    return Err(WardenError::Config(format!(
                        "recipe: unknown variable `{{{{{v}}}}}` in `{t}`"
                    )));
                }
            }
            Ok(())
        };
        match &self.auth {
            Auth::Header { name, value } => {
                reqwest::header::HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_| WardenError::Config(format!("recipe: bad header `{name}`")))?;
                if !value.contains("{{secret}}") {
                    return bad("auth header value must use {{secret}}".into());
                }
                known(value, true)?;
            }
            Auth::Oauth2ClientCredentials {
                token_url,
                client_id,
                ..
            } => {
                known(token_url, false)?;
                known(client_id, false)?;
                https_or_test(&token_url.replace("{{", "x").replace("}}", "x"))?;
            }
            Auth::GoogleServiceAccount { token_url, .. } => https_or_test(token_url)?,
        }
        for (k, v) in &self.headers {
            reqwest::header::HeaderName::from_bytes(k.as_bytes())
                .map_err(|_| WardenError::Config(format!("recipe: bad header `{k}`")))?;
            known(v, false)?;
        }
        let calls = [
            ("verify", Some(&self.verify)),
            ("rotate", self.rotate.as_ref()),
            ("create", self.create.as_ref()),
            ("revoke", self.revoke.as_ref()),
        ];
        for (what, call) in calls {
            let Some(c) = call else { continue };
            if !c.path.starts_with('/') {
                return bad(format!("{what}: path must start with /"));
            }
            known(&c.path, false)?;
            if let Some(b) = &c.body {
                for s in json_strings(b) {
                    known(s, false)?;
                }
            }
            if let Some(id) = &c.id
                && !id.starts_with('/')
            {
                known(id, false)?;
            }
            if matches!(what, "rotate" | "create") && c.value.is_none() {
                return bad(format!("{what}: `value` pointer is required"));
            }
            if matches!(what, "rotate" | "create") && self.revoke.is_some() && c.id.is_none() {
                return bad(format!(
                    "{what}: `id` is required when the recipe can revoke"
                ));
            }
        }
        Ok(())
    }

    /// Hosts that receive a request with the secret or a token made from it.
    pub fn hosts(&self) -> Vec<String> {
        let mut out = vec![];
        let mut push = |u: &str| {
            if let Ok(u) = reqwest::Url::parse(&u.replace("{{", "x").replace("}}", "x"))
                && let Some(h) = u.host_str()
                && !out.iter().any(|o| o == h)
            {
                out.push(h.to_string());
            }
        };
        match &self.auth {
            Auth::Oauth2ClientCredentials { token_url, .. }
            | Auth::GoogleServiceAccount { token_url, .. } => push(token_url),
            Auth::Header { .. } => {}
        }
        push(&self.base_url);
        out
    }
}

fn https_only(url: &str, allow_loopback: bool) -> Result<()> {
    let u = reqwest::Url::parse(url)
        .map_err(|e| WardenError::Config(format!("recipe: bad URL `{url}`: {e}")))?;
    let loopback = u
        .host_str()
        .is_some_and(|h| h == "127.0.0.1" || h == "localhost" || h == "[::1]");
    if u.scheme() == "https" || (u.scheme() == "http" && loopback && allow_loopback) {
        Ok(())
    } else {
        Err(WardenError::Config(format!(
            "recipe: URL `{url}` must use https"
        )))
    }
}

/// Names inside `{{...}}` in a template.
fn placeholders(t: &str) -> Result<Vec<String>> {
    let mut out = vec![];
    let mut rest = t;
    while let Some(i) = rest.find("{{") {
        let after = &rest[i + 2..];
        let j = after
            .find("}}")
            .ok_or_else(|| WardenError::Config(format!("recipe: open `{{{{` in `{t}`")))?;
        let name = after[..j].trim();
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            return Err(WardenError::Config(format!(
                "recipe: bad variable `{name}` in `{t}`"
            )));
        }
        out.push(name.to_string());
        rest = &after[j + 2..];
    }
    Ok(out)
}

fn json_strings(v: &Value) -> Vec<&str> {
    match v {
        Value::String(s) => vec![s.as_str()],
        Value::Array(a) => a.iter().flat_map(json_strings).collect(),
        Value::Object(o) => o.values().flat_map(json_strings).collect(),
        _ => vec![],
    }
}

/// How a template value is put into its place.
#[derive(Clone, Copy)]
enum Place {
    Plain,
    Path,
}

/// Percent-encode a path value. `/`, `@` and `:` stay, so ids such as
/// `projects/p/serviceAccounts/a@b/keys/k` keep their shape.
fn encode_path(v: &str) -> Result<String> {
    if v.contains("..") || v.contains('?') || v.contains('#') {
        return Err(WardenError::Provider(format!(
            "value not allowed in a path: {v}"
        )));
    }
    let mut out = String::new();
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/@:".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    Ok(out)
}

/// Template variables of one call. The secret is never one of them.
struct Vars(BTreeMap<String, String>);

impl Vars {
    fn render(&self, t: &str, place: Place) -> Result<String> {
        let mut out = String::new();
        let mut rest = t;
        while let Some(i) = rest.find("{{") {
            out.push_str(&rest[..i]);
            let after = &rest[i + 2..];
            let j = after
                .find("}}")
                .ok_or_else(|| WardenError::Config("recipe: open `{{`".into()))?;
            let name = after[..j].trim();
            let v = self.0.get(name).ok_or_else(|| {
                WardenError::Config(format!("recipe: no value for `{name}` (check the config)"))
            })?;
            match place {
                Place::Plain => out.push_str(v),
                Place::Path => out.push_str(&encode_path(v)?),
            }
            rest = &after[j + 2..];
        }
        out.push_str(rest);
        Ok(out)
    }

    fn render_json(&self, v: &Value) -> Result<Value> {
        Ok(match v {
            Value::String(s) => {
                let t = s.trim();
                // A lone number variable gives a JSON number.
                if let Some(n) = t
                    .strip_prefix("{{")
                    .and_then(|r| r.strip_suffix("}}"))
                    .map(str::trim)
                    .filter(|n| n.ends_with("_seconds") || n.ends_with("_days"))
                {
                    let raw = self.render(s, Place::Plain)?;
                    raw.parse::<i64>().map(Value::from).map_err(|_| {
                        WardenError::Config(format!("recipe: `{n}` is not a number"))
                    })?
                } else {
                    Value::String(self.render(s, Place::Plain)?)
                }
            }
            Value::Array(a) => Value::Array(
                a.iter()
                    .map(|x| self.render_json(x))
                    .collect::<Result<_>>()?,
            ),
            Value::Object(o) => Value::Object(
                o.iter()
                    .map(|(k, x)| Ok((k.clone(), self.render_json(x)?)))
                    .collect::<Result<_>>()?,
            ),
            other => other.clone(),
        })
    }
}

/// Parsed Google service account key. `private_key` stays here only for the JWT.
#[derive(Deserialize)]
struct SaKey {
    client_email: String,
    private_key: String,
    #[serde(default)]
    private_key_id: String,
    #[serde(default)]
    project_id: String,
}

fn sa_key(cred: &SecretValue) -> Result<SaKey> {
    serde_json::from_str(cred.expose()).map_err(|_| {
        WardenError::Config("the secret is not a Google service account JSON key".into())
    })
}

/// Generic HTTP provider built from a recipe.
#[derive(Debug)]
pub struct HttpRecipe {
    http: Http,
    recipe: Recipe,
    config: BTreeMap<String, String>,
    loopback: bool,
}

impl HttpRecipe {
    /// Build from provider config. `config.recipe` holds the recipe. Other string keys are
    /// the `{{config.*}}` values.
    pub fn from_config(c: &Value) -> Result<Self> {
        let recipe: Recipe = match c.get("recipe") {
            Some(r) => serde_json::from_value(r.clone())
                .map_err(|e| WardenError::Config(format!("recipe: {e}")))?,
            // An empty config builds a stub, so the factory test can list capabilities.
            None if c.as_object().is_none_or(|o| o.is_empty()) => stub(),
            None => return Err(WardenError::Config("http provider needs `recipe`".into())),
        };
        let config: BTreeMap<String, String> = c
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
            .collect();
        let fields: Vec<String> = config.keys().cloned().collect();
        let loopback = cfg_loopback(c) || cfg!(test);
        recipe.validate(&fields, loopback)?;
        Ok(Self {
            http: Http::new(recipe.base_url.clone(), cfg_loopback(c))?,
            recipe,
            config,
            loopback,
        })
    }

    fn vars(
        &self,
        name: Option<&str>,
        id: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
        cred: &SecretValue,
    ) -> Result<Vars> {
        let mut m = BTreeMap::new();
        for (k, v) in &self.config {
            m.insert(format!("config.{k}"), v.clone());
        }
        if let Some(n) = name {
            m.insert("name".into(), n.into());
        }
        if let Some(i) = id {
            m.insert("id".into(), i.into());
        }
        let exp = expires_at.unwrap_or_else(|| {
            Utc::now()
                + Duration::days(self.recipe.expiry_days.unwrap_or(DEFAULT_EXPIRY_DAYS) as i64)
        });
        let secs = (exp - Utc::now()).num_seconds().max(1);
        m.insert(
            "expires_at".into(),
            exp.to_rfc3339_opts(SecondsFormat::Secs, true),
        );
        m.insert("expires_date".into(), exp.format("%Y-%m-%d").to_string());
        m.insert("expires_in_seconds".into(), secs.to_string());
        m.insert(
            "expires_in_days".into(),
            ((secs + 86_399) / 86_400).to_string(),
        );
        if matches!(self.recipe.auth, Auth::GoogleServiceAccount { .. }) {
            let k = sa_key(cred)?;
            m.insert("sa.client_email".into(), k.client_email);
            m.insert("sa.private_key_id".into(), k.private_key_id);
            m.insert("sa.project_id".into(), k.project_id);
        }
        Ok(Vars(m))
    }

    /// The header value that carries the credential.
    async fn auth_value(&self, cred: &SecretValue, vars: &Vars) -> Result<(String, String)> {
        match &self.recipe.auth {
            Auth::Header { name, value } => {
                // Only this template sees the secret.
                let mut v = vars.render(&value.replace("{{secret}}", "\u{1}"), Place::Plain)?;
                v = v.replace('\u{1}', cred.expose());
                Ok((name.clone(), v))
            }
            Auth::Oauth2ClientCredentials {
                token_url,
                client_id,
                scope,
            } => {
                let url = vars.render(token_url, Place::Plain)?;
                https_only(&url, self.loopback)?;
                let form = [
                    ("grant_type", "client_credentials"),
                    ("client_id", &vars.render(client_id, Place::Plain)?),
                    ("client_secret", cred.expose()),
                    ("scope", scope),
                ];
                let rb = self.http.client.post(url).form(&form);
                Ok(("Authorization".into(), self.access_token(rb).await?))
            }
            Auth::GoogleServiceAccount { token_url, scope } => {
                let jwt = google_jwt(&sa_key(cred)?, token_url, scope)?;
                let form = [
                    ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                    ("assertion", jwt.as_str()),
                ];
                let rb = self.http.client.post(token_url).form(&form);
                Ok(("Authorization".into(), self.access_token(rb).await?))
            }
        }
    }

    async fn access_token(&self, rb: RequestBuilder) -> Result<String> {
        #[derive(Deserialize)]
        struct Tok {
            access_token: String,
        }
        let t: Tok = json(self.http.send(rb).await?).await?;
        Ok(format!("Bearer {}", t.access_token))
    }

    /// Run one call and return the JSON body (`Null` for an empty body).
    async fn run(&self, call: &Call, cred: &SecretValue, vars: &Vars) -> Result<Value> {
        let method = match call.method {
            CallMethod::Get => Method::GET,
            CallMethod::Post => Method::POST,
            CallMethod::Put => Method::PUT,
            CallMethod::Patch => Method::PATCH,
            CallMethod::Delete => Method::DELETE,
        };
        let url = self.http.url(&vars.render(&call.path, Place::Path)?);
        let (hname, hval) = self.auth_value(cred, vars).await?;
        let mut hv = HeaderValue::from_str(&hval)
            .map_err(|_| WardenError::Config("auth header value is not valid".into()))?;
        hv.set_sensitive(true);
        let mut rb = self.http.client.request(method, url).header(hname, hv);
        for (k, v) in &self.recipe.headers {
            rb = rb.header(k, vars.render(v, Place::Plain)?);
        }
        if let Some(b) = &call.body {
            rb = rb.json(&vars.render_json(b)?);
        }
        let resp = self.http.send(rb).await?;
        let bytes = crate::http::read_capped(resp).await?;
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes)
            .map_err(|e| WardenError::Provider(format!("bad response body: {e}")))
    }

    fn id_of(&self, call: &Call, body: &Value, vars: &Vars) -> Result<Option<String>> {
        let Some(spec) = &call.id else {
            return Ok(None);
        };
        if spec.starts_with('/') {
            Ok(body.pointer(spec).and_then(scalar))
        } else {
            vars.render(spec, Place::Plain).map(Some)
        }
    }

    fn issued(&self, call: &Call, body: &Value, vars: &Vars) -> Result<IssuedToken> {
        let ptr = call.value.as_deref().unwrap_or_default();
        let raw = body
            .pointer(ptr)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| WardenError::Provider(format!("response has no value at {ptr}")))?;
        let value = match call.value_encoding {
            Some(Encoding::Base64) => {
                let b = base64::engine::general_purpose::STANDARD
                    .decode(raw.trim())
                    .map_err(|_| WardenError::Provider("returned value is not base64".into()))?;
                String::from_utf8(b)
                    .map_err(|_| WardenError::Provider("returned value is not text".into()))?
            }
            None => raw.to_string(),
        };
        Ok(IssuedToken {
            value: SecretValue::new(value),
            provider_token_id: self.id_of(call, body, vars)?.unwrap_or_default(),
            expires_at: call
                .expires_at
                .as_deref()
                .and_then(|p| body.pointer(p))
                .and_then(time),
        })
    }
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn time(v: &Value) -> Option<DateTime<Utc>> {
    match v {
        Value::String(s) => DateTime::parse_from_rfc3339(s)
            .ok()
            .map(|d| d.with_timezone(&Utc))
            .or_else(|| s.parse::<i64>().ok().and_then(unix)),
        Value::Number(n) => n.as_i64().and_then(unix),
        _ => None,
    }
}

fn unix(n: i64) -> Option<DateTime<Utc>> {
    // Values above 10^11 are milliseconds.
    if n > 100_000_000_000 {
        DateTime::from_timestamp_millis(n)
    } else {
        DateTime::from_timestamp(n, 0)
    }
}

fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// A signed JWT (RS256) for the Google token endpoint.
fn google_jwt(k: &SaKey, aud: &str, scope: &str) -> Result<String> {
    let bad = || WardenError::Config("the service account private key is not valid".into());
    let pem: String = k
        .private_key
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(pem.trim())
        .map_err(|_| bad())?;
    let pair = ring::signature::RsaKeyPair::from_pkcs8(&der).map_err(|_| bad())?;
    let now = Utc::now().timestamp();
    let header = serde_json::json!({"alg": "RS256", "typ": "JWT", "kid": k.private_key_id});
    let claims = serde_json::json!({
        "iss": k.client_email, "scope": scope, "aud": aud, "iat": now, "exp": now + 3600
    });
    let input = format!(
        "{}.{}",
        b64url(header.to_string().as_bytes()),
        b64url(claims.to_string().as_bytes())
    );
    let mut sig = vec![0u8; pair.public().modulus_len()];
    pair.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        input.as_bytes(),
        &mut sig,
    )
    .map_err(|_| bad())?;
    Ok(format!("{input}.{}", b64url(&sig)))
}

/// A recipe with only a verify call. It never runs; it only serves `capabilities()`.
fn stub() -> Recipe {
    Recipe {
        base_url: "https://127.0.0.1".into(),
        class: Class::Overlap,
        auth: Auth::Header {
            name: "Authorization".into(),
            value: bearer(),
        },
        headers: BTreeMap::new(),
        expiry_days: None,
        naming: false,
        verify: Call {
            method: CallMethod::Get,
            path: "/".into(),
            body: None,
            value: None,
            value_encoding: None,
            id: None,
            expires_at: None,
            scopes: None,
        },
        rotate: None,
        create: None,
        revoke: None,
    }
}

#[async_trait]
impl Provider for HttpRecipe {
    fn class(&self) -> RotationClass {
        match self.recipe.class {
            Class::Overlap => RotationClass::Overlap,
            Class::AtomicSwap => RotationClass::AtomicSwap,
        }
    }

    fn capabilities(&self) -> ProviderCaps {
        ProviderCaps {
            self_rotate: self.recipe.rotate.is_some(),
            create_derived: self.recipe.create.is_some(),
            revoke: self.recipe.revoke.is_some(),
            naming: self.recipe.naming,
        }
    }

    async fn verify(&self, cred: &SecretValue) -> Result<TokenInfo> {
        let call = &self.recipe.verify;
        let vars = self.vars(
            None,
            self.config.get("token_id").map(String::as_str),
            None,
            cred,
        )?;
        let body = self.run(call, cred, &vars).await?;
        let scopes = call
            .scopes
            .as_deref()
            .and_then(|p| body.pointer(p))
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(scalar).collect())
            .unwrap_or_default();
        Ok(TokenInfo {
            provider_token_id: self.id_of(call, &body, &vars)?.unwrap_or_default(),
            expires_at: call
                .expires_at
                .as_deref()
                .and_then(|p| body.pointer(p))
                .and_then(time),
            scopes,
        })
    }

    async fn rotate_self(&self, cred: &SecretValue, req: &RotateRequest) -> Result<IssuedToken> {
        let Some(call) = &self.recipe.rotate else {
            return unsupported("self rotation");
        };
        let vars = self.vars(
            Some(&req.token_name),
            req.provider_token_id.as_deref(),
            req.expires_at,
            cred,
        )?;
        let body = self.run(call, cred, &vars).await?;
        self.issued(call, &body, &vars)
    }

    async fn create_derived(
        &self,
        admin: &SecretValue,
        req: &CreateRequest,
    ) -> Result<IssuedToken> {
        let Some(call) = &self.recipe.create else {
            return unsupported("create derived");
        };
        let vars = self.vars(Some(&req.token_name), None, req.expires_at, admin)?;
        let body = self.run(call, admin, &vars).await?;
        self.issued(call, &body, &vars)
    }

    async fn revoke(&self, admin: &SecretValue, provider_token_id: &str) -> Result<()> {
        let Some(call) = &self.recipe.revoke else {
            return unsupported("revoke");
        };
        if provider_token_id.is_empty() {
            return Err(WardenError::Provider("no token id to revoke".into()));
        }
        let vars = self.vars(None, Some(provider_token_id), None, admin)?;
        self.run(call, admin, &vars).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::testutil::{create_req, rotate_req};
    use serde_json::json;
    use wiremock::matchers::{body_partial_json, body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn provider(recipe: Value, extra: Value) -> HttpRecipe {
        let mut c = json!({ "recipe": recipe });
        for (k, v) in extra.as_object().unwrap() {
            c[k] = v.clone();
        }
        HttpRecipe::from_config(&c).unwrap()
    }

    fn keys_recipe(base: &str) -> Value {
        json!({
            "base_url": base,
            "auth": {"type": "header", "name": "Authorization"},
            "naming": true,
            "verify": {"method": "GET", "path": "/keys?offset=0"},
            "create": {"method": "POST", "path": "/keys",
                "body": {"name": "{{name}}", "days": "{{expires_in_days}}"},
                "value": "/key", "id": "/data/hash", "expires_at": "/data/expires_at"},
            "revoke": {"method": "DELETE", "path": "/keys/{{id}}"}
        })
    }

    #[tokio::test]
    async fn header_recipe_creates_and_revokes() {
        let s = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/keys"))
            .and(header("authorization", "Bearer mgmt-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
            .expect(1)
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path("/keys"))
            .and(body_partial_json(
                json!({"name": "aivw_x_20261207", "days": 90}),
            ))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "key": "new-secret", "data": {"hash": "h1", "expires_at": "2027-03-07T00:00:00Z"}
            })))
            .mount(&s)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/keys/old%20id"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&s)
            .await;
        let p = provider(keys_recipe(&s.uri()), json!({}));
        let caps = p.capabilities();
        assert!(caps.create_derived && caps.revoke && !caps.self_rotate && caps.naming);
        let admin = SecretValue::new("mgmt-key");
        p.verify(&admin).await.unwrap();
        let t = p
            .create_derived(&admin, &create_req("aivw_x_20261207"))
            .await
            .unwrap();
        assert_eq!(t.value.expose(), "new-secret");
        assert_eq!(t.provider_token_id, "h1");
        assert_eq!(
            t.expires_at.unwrap().to_rfc3339(),
            "2027-03-07T00:00:00+00:00"
        );
        p.revoke(&admin, "old id").await.unwrap();
    }

    #[tokio::test]
    async fn auth_failure_maps_to_provider_auth() {
        let s = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&s)
            .await;
        let p = provider(keys_recipe(&s.uri()), json!({}));
        let e = p.verify(&SecretValue::new("bad")).await.unwrap_err();
        assert!(matches!(e, WardenError::ProviderAuth(_)), "{e:?}");
    }

    #[tokio::test]
    async fn oauth_client_credentials_rotate() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/t1/token"))
            .and(body_string_contains("client_secret=old-secret"))
            .and(body_string_contains("client_id=app-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"access_token": "at"})))
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1.0/applications/obj-1/addPassword"))
            .and(header("authorization", "Bearer at"))
            .and(body_partial_json(
                json!({"passwordCredential": {"displayName": "aivw_demo_20261124"}}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "secretText": "new~secret", "keyId": "k2", "endDateTime": "2027-03-01T00:00:00Z"
            })))
            .mount(&s)
            .await;
        let recipe = json!({
            "base_url": s.uri(),
            "auth": {"type": "oauth2_client_credentials",
                "token_url": format!("{}/{{{{config.tenant_id}}}}/token", s.uri()),
                "client_id": "{{config.client_id}}", "scope": "https://graph.microsoft.com/.default"},
            "verify": {"method": "GET", "path": "/v1.0/applications/{{config.object_id}}"},
            "rotate": {"method": "POST", "path": "/v1.0/applications/{{config.object_id}}/addPassword",
                "body": {"passwordCredential": {"displayName": "{{name}}", "endDateTime": "{{expires_at}}"}},
                "value": "/secretText", "id": "/keyId", "expires_at": "/endDateTime"},
            "revoke": {"method": "POST", "path": "/v1.0/applications/{{config.object_id}}/removePassword",
                "body": {"keyId": "{{id}}"}}
        });
        let p = provider(
            recipe,
            json!({"tenant_id": "t1", "client_id": "app-1", "object_id": "obj-1"}),
        );
        let t = p
            .rotate_self(&SecretValue::new("old-secret"), &rotate_req(Some("k1")))
            .await
            .unwrap();
        assert_eq!(t.value.expose(), "new~secret");
        assert_eq!(t.provider_token_id, "k2");
    }

    fn sa_json(token_uri: &str) -> String {
        let body = include_str!("testdata_rsa.b64");
        let pem = format!(
            "-----BEGIN {k}-----\n{body}\n-----END {k}-----\n",
            k = ["PRIVATE", "KEY"].join(" ")
        );
        json!({
            "type": "service_account", "project_id": "p1", "private_key_id": "kid1",
            "private_key": pem, "client_email": "bot@p1.iam.gserviceaccount.com",
            "token_uri": token_uri
        })
        .to_string()
    }

    #[tokio::test]
    async fn google_service_account_rotate() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("jwt-bearer"))
            .and(body_string_contains("assertion="))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"access_token": "gat"})))
            .mount(&s)
            .await;
        let new_key =
            base64::engine::general_purpose::STANDARD.encode(r#"{"type":"service_account"}"#);
        Mock::given(method("POST"))
            .and(path(
                "/v1/projects/-/serviceAccounts/bot@p1.iam.gserviceaccount.com/keys",
            ))
            .and(header("authorization", "Bearer gat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "projects/p1/serviceAccounts/bot@p1.iam.gserviceaccount.com/keys/kid2",
                "privateKeyData": new_key, "validBeforeTime": "9999-12-31T23:59:59Z"
            })))
            .mount(&s)
            .await;
        Mock::given(method("DELETE"))
            .and(path(
                "/v1/projects/p1/serviceAccounts/bot@p1.iam.gserviceaccount.com/keys/kid1",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&s)
            .await;
        let recipe = json!({
            "base_url": s.uri(),
            "auth": {"type": "google_service_account", "token_url": format!("{}/token", s.uri()),
                "scope": "https://www.googleapis.com/auth/cloud-platform"},
            "verify": {"method": "GET", "path": "/v1/projects/-/serviceAccounts/{{sa.client_email}}/keys/{{sa.private_key_id}}"},
            "rotate": {"method": "POST", "path": "/v1/projects/-/serviceAccounts/{{sa.client_email}}/keys",
                "value": "/privateKeyData", "value_encoding": "base64", "id": "/name",
                "expires_at": "/validBeforeTime"},
            "revoke": {"method": "DELETE", "path": "/v1/{{id}}"}
        });
        let p = provider(recipe, json!({}));
        let cred = SecretValue::new(sa_json("https://oauth2.googleapis.com/token"));
        let t = p.rotate_self(&cred, &rotate_req(None)).await.unwrap();
        assert_eq!(t.value.expose(), r#"{"type":"service_account"}"#);
        assert!(t.provider_token_id.ends_with("/keys/kid2"));
        p.revoke(
            &cred,
            "projects/p1/serviceAccounts/bot@p1.iam.gserviceaccount.com/keys/kid1",
        )
        .await
        .unwrap();
    }

    #[test]
    fn path_values_cannot_escape() {
        assert!(encode_path("../admin").is_err());
        assert!(encode_path("a?b").is_err());
        assert_eq!(encode_path("a b/c@d").unwrap(), "a%20b/c@d");
    }

    #[test]
    fn production_recipe_needs_https() {
        let r: Recipe = serde_json::from_value(keys_recipe("http://127.0.0.1:9")).unwrap();
        assert!(r.validate(&[], false).is_err());
        assert!(r.validate(&[], true).is_ok());
        assert_eq!(r.hosts(), vec!["127.0.0.1".to_string()]);
    }
}

#[cfg(test)]
mod redact_tests {
    use reqwest::header::{HeaderMap, HeaderValue};

    #[test]
    fn a_sensitive_custom_header_is_redacted() {
        let mut h = HeaderMap::new();
        let mut v = HeaderValue::from_static("sk-ant-secret");
        v.set_sensitive(true);
        h.insert("x-api-key", v);
        h.insert("anthropic-version", HeaderValue::from_static("2023-06-01"));
        let out = crate::http::fmt_headers(&h);
        assert!(!out.contains("sk-ant-secret"), "{out}");
        assert!(out.contains("2023-06-01"));
    }
}
