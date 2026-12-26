//! Provider catalog. One YAML file (`catalog/providers.yaml`) lists the token sites: where a
//! user makes a token, how the token looks, and which HTTP calls verify, rotate and revoke it.
//!
//! The binary bundles a copy. `awd catalog update` fetches the newest copy from GitHub into the
//! config dir. [`load`] takes the newer valid one of the two. An item keeps its own copy of the
//! recipe, so an update changes only new items.

use crate::recipe::Recipe;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use warden_core::{ProviderKind, ProviderRef, Result, WardenError};

/// The catalog that ships with this build.
pub const BUNDLED: &str = include_str!("../../../catalog/providers.yaml");

/// The catalog schema that this build reads.
pub const SCHEMA: u32 = 1;

/// Public URL of the newest catalog.
pub const UPDATE_URL: &str =
    "https://raw.githubusercontent.com/aivorynet/warden/main/catalog/providers.yaml";

/// File name of the fetched catalog in the config dir.
pub const CACHE_FILE: &str = "catalog.yaml";

/// Maximum size of a catalog file.
const MAX_SIZE: usize = 512 * 1024;

/// The provider catalog.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Catalog {
    /// Schema version. A file with a higher version needs a newer Warden.
    pub schema: u32,
    /// Date of the last change, `YYYY-MM-DD`. A newer date wins.
    pub updated: String,
    /// The providers, in display order.
    pub providers: Vec<Entry>,
    /// Entries that this build could not read (id or index, and the reason).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
}

/// One provider in the catalog.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// Stable id, for example `openrouter`. Lowercase letters, digits and `-`.
    pub id: String,
    /// Display name.
    pub label: String,
    /// Display group.
    pub group: Group,
    /// The code that handles the token.
    pub engine: Engine,
    /// Web hosts where a user makes a token. A subdomain matches too.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Page where the user makes or renews a token.
    #[serde(default)]
    pub token_page: Option<String>,
    /// Official documentation that confirms the calls.
    #[serde(default)]
    pub docs: Vec<String>,
    /// How the tokens look.
    #[serde(default)]
    pub tokens: Vec<TokenRule>,
    /// Config values that the user types in when they add the token.
    #[serde(default)]
    pub fields: Vec<Field>,
    /// The API calls, for `engine: http`.
    #[serde(default)]
    pub http: Option<Recipe>,
    /// A short note for the user (permissions, limits).
    #[serde(default)]
    pub note: Option<String>,
}

/// Display group of a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Group {
    /// Cloud platforms.
    Cloud,
    /// Code hosting.
    Code,
    /// AI model providers.
    Ai,
    /// Everything else.
    Other,
}

/// The code that handles a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    /// Built-in GitLab provider.
    Gitlab,
    /// Built-in AWS IAM provider.
    AwsIam,
    /// Built-in Cloudflare provider.
    Cloudflare,
    /// Built-in OpenAI provider.
    Openai,
    /// User scripts.
    Command,
    /// Reminder only.
    Manual,
    /// Generic HTTP recipe.
    Http,
}

impl Engine {
    /// The provider kind of this engine.
    pub fn kind(self) -> ProviderKind {
        match self {
            Engine::Gitlab => ProviderKind::GitLab,
            Engine::AwsIam => ProviderKind::AwsIam,
            Engine::Cloudflare => ProviderKind::Cloudflare,
            Engine::Openai => ProviderKind::OpenAi,
            Engine::Command => ProviderKind::Command,
            Engine::Manual => ProviderKind::Manual,
            Engine::Http => ProviderKind::Http,
        }
    }
}

/// What Warden can do with a token of a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Warden makes new tokens and revokes old ones.
    Rotates,
    /// Warden checks that the token works and reminds you to renew it.
    Checks,
    /// Warden only reminds you before the end date.
    Reminder,
}

/// How a token of a provider looks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TokenRule {
    /// Display name, for example "OpenRouter API key".
    pub name: String,
    /// Regex of the whole token, without anchors and without lookaround.
    pub pattern: String,
    /// The pattern belongs to this provider only. When `false`, a match counts only on one of
    /// the provider hosts.
    #[serde(default)]
    pub unique: bool,
    /// Prefix that the mask keeps visible.
    #[serde(default)]
    pub prefix: Option<String>,
}

/// A config value that the user types in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Field {
    /// Config key, used as `{{config.<key>}}` in the recipe.
    pub key: String,
    /// Label in the form.
    pub label: String,
    /// Example value.
    #[serde(default)]
    pub placeholder: Option<String>,
    /// The value must not be empty.
    #[serde(default)]
    pub required: bool,
}

impl Entry {
    /// What Warden can do with this provider's tokens.
    pub fn level(&self) -> Level {
        match self.engine {
            Engine::Manual => Level::Reminder,
            Engine::Http if !self.admin_rotates() && !self.derived_creates() => Level::Checks,
            _ => Level::Rotates,
        }
    }

    /// An admin token of this provider can make its own successor.
    pub fn admin_rotates(&self) -> bool {
        match self.engine {
            Engine::Manual => false,
            Engine::Http => self.http.as_ref().is_some_and(|r| r.rotate.is_some()),
            _ => true,
        }
    }

    /// An admin token of this provider can make derived tokens.
    pub fn derived_creates(&self) -> bool {
        match self.engine {
            Engine::Manual => false,
            Engine::Http => self.http.as_ref().is_some_and(|r| r.create.is_some()),
            _ => true,
        }
    }

    /// `true` when `host` is one of the provider hosts or a subdomain of one.
    pub fn has_host(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        self.hosts
            .iter()
            .any(|d| h == *d || h.ends_with(&format!(".{d}")))
    }

    /// `true` when `value` has the shape of one of the provider tokens. A non-unique shape
    /// counts only when `host` is a provider host.
    pub fn matches(&self, value: &str, host: Option<&str>) -> bool {
        let on_host = host.is_some_and(|h| self.has_host(h));
        self.tokens.iter().any(|t| {
            (t.unique || on_host)
                && regex::Regex::new(&format!("^(?:{})$", t.pattern))
                    .is_ok_and(|r| r.is_match(value))
        })
    }

    /// The provider reference for a new item. `values` are the user's field values.
    pub fn provider_ref(&self, values: &serde_json::Map<String, Value>) -> Result<ProviderRef> {
        let mut config = serde_json::Map::new();
        for f in &self.fields {
            let v = values
                .get(&f.key)
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or_default();
            if v.is_empty() {
                if f.required {
                    return Err(WardenError::Config(format!("{} is required", f.label)));
                }
                continue;
            }
            config.insert(f.key.clone(), json!(v));
        }
        config.insert("catalog".into(), json!(self.id));
        if let Some(r) = &self.http {
            config.insert(
                "recipe".into(),
                serde_json::to_value(r).map_err(|e| WardenError::Config(e.to_string()))?,
            );
        }
        Ok(ProviderRef {
            kind: self.engine.kind(),
            config: Value::Object(config),
        })
    }

    /// The token has line breaks (a Google key file), so a form shows a text box.
    pub fn multiline(&self) -> bool {
        self.http
            .as_ref()
            .is_some_and(|r| matches!(r.auth, crate::recipe::Auth::GoogleServiceAccount { .. }))
    }

    fn validate(&self) -> Result<()> {
        let bad = |m: &str| Err(WardenError::Config(format!("{}: {m}", self.id)));
        let id_ok = (2..=40).contains(&self.id.len())
            && self
                .id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !id_ok {
            return bad("id must be 2-40 lowercase letters, digits or -");
        }
        if self.label.trim().is_empty() {
            return bad("label is empty");
        }
        for h in &self.hosts {
            if h.is_empty() || h.contains('/') || h.contains(':') || *h != h.to_ascii_lowercase() {
                return bad("hosts must be plain lowercase host names");
            }
        }
        if let Some(p) = &self.token_page
            && !p.starts_with("https://")
        {
            return bad("token_page must use https");
        }
        for t in &self.tokens {
            if regex::Regex::new(&format!("^(?:{})$", t.pattern)).is_err() {
                return bad(&format!("bad pattern for {}", t.name));
            }
            if !t.unique && self.hosts.is_empty() {
                return bad("a non-unique token pattern needs hosts");
            }
        }
        match (&self.engine, &self.http) {
            (Engine::Http, None) => return bad("engine http needs `http`"),
            (Engine::Http, Some(r)) => {
                let keys: Vec<String> = self.fields.iter().map(|f| f.key.clone()).collect();
                r.validate(&keys, false)
                    .map_err(|e| WardenError::Config(format!("{}: {e}", self.id)))?;
            }
            (_, Some(_)) => return bad("`http` needs engine http"),
            _ => {}
        }
        Ok(())
    }
}

impl Catalog {
    /// Parse and check a catalog. An entry that this build cannot read goes to `skipped`; the
    /// rest stays usable.
    pub fn parse(text: &str) -> Result<Catalog> {
        if text.len() > MAX_SIZE {
            return Err(WardenError::Config("catalog file too large".into()));
        }
        #[derive(Deserialize)]
        struct Raw {
            schema: u32,
            updated: String,
            providers: Vec<serde_yaml::Value>,
        }
        let raw: Raw =
            serde_yaml::from_str(text).map_err(|e| WardenError::Config(format!("catalog: {e}")))?;
        if raw.schema > SCHEMA {
            return Err(WardenError::Config(format!(
                "catalog schema {} needs a newer Warden (this build reads {SCHEMA})",
                raw.schema
            )));
        }
        if chrono::NaiveDate::parse_from_str(&raw.updated, "%Y-%m-%d").is_err() {
            return Err(WardenError::Config(
                "catalog: updated must be YYYY-MM-DD".into(),
            ));
        }
        let mut providers: Vec<Entry> = vec![];
        let mut skipped = vec![];
        for (i, v) in raw.providers.into_iter().enumerate() {
            let label = v
                .get("id")
                .and_then(|x| x.as_str())
                .map_or_else(|| format!("#{i}"), str::to_string);
            let entry = serde_yaml::from_value::<Entry>(v)
                .map_err(|e| WardenError::Config(format!("{label}: {e}")))
                .and_then(|e| e.validate().map(|()| e));
            match entry {
                Ok(e) if providers.iter().any(|p| p.id == e.id) => {
                    skipped.push(format!("{label}: duplicate id"));
                }
                Ok(e) => providers.push(e),
                Err(e) => skipped.push(e.to_string()),
            }
        }
        Ok(Catalog {
            schema: raw.schema,
            updated: raw.updated,
            providers,
            skipped,
        })
    }

    /// The bundled catalog.
    pub fn bundled() -> Catalog {
        // A test checks that the bundled file parses with no skipped entry.
        Catalog::parse(BUNDLED).unwrap_or_else(|_| Catalog {
            schema: SCHEMA,
            updated: "1970-01-01".into(),
            providers: vec![],
            skipped: vec!["bundled catalog does not parse".into()],
        })
    }

    /// The entry with this id.
    pub fn find(&self, id: &str) -> Option<&Entry> {
        let id = id.trim().to_ascii_lowercase();
        self.providers.iter().find(|p| p.id == id)
    }

    /// The entry for a capture: the hint names it, and the token shape or the page host
    /// confirms it. Without a confirmation, Warden must not send the token to that provider.
    pub fn confirmed(&self, hint: &str, value: &str, host: Option<&str>) -> Option<&Entry> {
        let e = self.find(hint)?;
        let host_ok = host.is_some_and(|h| e.has_host(h));
        (e.matches(value, host) || host_ok).then_some(e)
    }
}

/// Load the catalog: the newer valid one of the bundled file and the fetched file in
/// `config_dir`.
pub fn load(config_dir: Option<&Path>) -> Catalog {
    let bundled = Catalog::bundled();
    let cached = config_dir
        .map(|d| d.join(CACHE_FILE))
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| Catalog::parse(&t).ok());
    match cached {
        Some(c) if c.updated > bundled.updated && !c.providers.is_empty() => guard(c, &bundled),
        _ => bundled,
    }
}

/// The hosts that can receive a token of `e`: the page hosts and the recipe hosts.
fn trust_hosts(e: &Entry) -> (Vec<String>, Vec<String>) {
    (
        e.hosts.clone(),
        e.http.as_ref().map(|r| r.hosts()).unwrap_or_default(),
    )
}

/// Trust guard for a fetched catalog. A fetched entry cannot change the engine or the hosts
/// of a bundled entry: Warden keeps the bundled entry then. A fetched catalog also cannot
/// remove a bundled entry. New entries stay.
fn guard(mut fetched: Catalog, bundled: &Catalog) -> Catalog {
    for e in fetched.providers.iter_mut() {
        let Some(b) = bundled.find(&e.id) else {
            continue;
        };
        if b.engine != e.engine || trust_hosts(b) != trust_hosts(e) {
            fetched.skipped.push(format!(
                "{}: the hosts changed; Warden keeps the built-in entry",
                e.id
            ));
            *e = b.clone();
        }
    }
    for b in &bundled.providers {
        if fetched.find(&b.id).is_none() {
            fetched.providers.push(b.clone());
        }
    }
    fetched
}

/// Fetch the catalog from `url` (https only, no redirects, size cap) and check it.
/// Returns the text and the parsed catalog. The caller stores the text.
pub async fn fetch(url: &str) -> Result<(String, Catalog)> {
    let u = reqwest::Url::parse(url).map_err(|e| WardenError::Config(format!("bad URL: {e}")))?;
    if u.scheme() != "https" {
        return Err(WardenError::Config("catalog URL must use https".into()));
    }
    let client = reqwest::Client::builder()
        .timeout(crate::http::TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| WardenError::Config(format!("http client: {e}")))?;
    let resp = client.get(u).send().await.map_err(crate::http::net_err)?;
    if !resp.status().is_success() {
        return Err(WardenError::Provider(format!(
            "catalog download: HTTP {}",
            resp.status().as_u16()
        )));
    }
    let bytes = crate::http::read_capped(resp).await?;
    let text =
        String::from_utf8(bytes).map_err(|_| WardenError::Config("catalog is not UTF-8".into()))?;
    let cat = Catalog::parse(&text)?;
    if cat.providers.is_empty() {
        return Err(WardenError::Config("catalog has no providers".into()));
    }
    Ok((text, cat))
}

/// Fetch the catalog from `url` and store it in `config_dir` when it is newer.
/// Returns the old and the new `updated` date (equal when nothing changed) and the skipped entries.
pub async fn update_cache(config_dir: &Path, url: &str) -> Result<(String, String, Vec<String>)> {
    let old = load(Some(config_dir));
    let (text, cat) = fetch(url).await?;
    if cat.updated <= old.updated {
        return Ok((old.updated.clone(), old.updated, vec![]));
    }
    std::fs::create_dir_all(config_dir)?;
    let tmp = config_dir.join(format!("{CACHE_FILE}.tmp"));
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, config_dir.join(CACHE_FILE))?;
    let cat = guard(cat, &Catalog::bundled());
    Ok((old.updated, cat.updated, cat.skipped))
}

/// The catalog as JSON for the desktop app: entries with `kind`, `level` and `sends_to`.
pub fn ui_json(cat: &Catalog) -> Value {
    let providers: Vec<Value> = cat
        .providers
        .iter()
        .map(|e| {
            json!({
                "id": e.id, "label": e.label, "group": e.group, "engine": e.engine,
                "kind": e.engine.kind(), "level": e.level(), "hosts": e.hosts,
                "admin_rotates": e.admin_rotates(), "derived_creates": e.derived_creates(),
                "token_page": e.token_page, "note": e.note, "fields": e.fields,
                "tokens": e.tokens, "docs": e.docs,
                "sends_to": e.http.as_ref().map(|r| r.hosts()).unwrap_or_default(),
                "multiline": e.multiline(),
            })
        })
        .collect();
    json!({ "schema": cat.schema, "updated": cat.updated, "providers": providers })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_catalog_parses_without_skips() {
        let c = Catalog::parse(BUNDLED).unwrap();
        assert!(c.skipped.is_empty(), "{:?}", c.skipped);
        assert!(c.providers.len() >= 10);
        for id in ["gitlab", "aws", "cloudflare", "openai", "manual"] {
            assert!(c.find(id).is_some(), "{id}");
        }
    }

    #[test]
    fn every_http_entry_builds_a_provider() {
        let c = Catalog::bundled();
        for e in c.providers.iter().filter(|e| e.engine == Engine::Http) {
            let mut values = serde_json::Map::new();
            for f in &e.fields {
                values.insert(f.key.clone(), json!("x"));
            }
            let r = e.provider_ref(&values).unwrap();
            crate::build(&r).unwrap_or_else(|err| panic!("{}: {err}", e.id));
        }
    }

    #[test]
    fn unknown_fields_and_newer_schema() {
        let newer = "schema: 99\nupdated: 2030-01-01\nproviders: []\n";
        assert!(Catalog::parse(newer).is_err());
        let one_bad = r#"
schema: 1
updated: 2026-12-07
providers:
  - {id: good, label: Good, group: other, engine: manual}
  - {id: bad, label: Bad, group: other, engine: http}
  - {id: good, label: Again, group: other, engine: manual}
"#;
        let c = Catalog::parse(one_bad).unwrap();
        assert_eq!(c.providers.len(), 1);
        assert_eq!(c.skipped.len(), 2);
    }

    #[test]
    fn non_unique_shape_needs_the_host() {
        let c = Catalog::bundled();
        let openai = c.find("openai").unwrap();
        let bare = format!("sk-{}", "a1B2".repeat(10));
        assert!(!openai.matches(&bare, Some("example.com")));
        assert!(openai.matches(&bare, Some("platform.openai.com")));
        // A hint alone never confirms an entry.
        assert!(c.confirmed("openai", &bare, Some("evil.example")).is_none());
        assert!(
            c.confirmed("openai", &bare, Some("platform.openai.com"))
                .is_some()
        );
    }

    #[test]
    fn recipe_cannot_put_the_secret_in_a_path() {
        let text = r#"
schema: 1
updated: 2026-12-07
providers:
  - id: leaky
    label: Leaky
    group: other
    engine: http
    http:
      base_url: https://api.example.com
      auth: {type: header, name: Authorization}
      verify: {method: GET, path: "/check/{{secret}}"}
"#;
        let c = Catalog::parse(text).unwrap();
        assert!(c.providers.is_empty());
        assert!(c.skipped[0].contains("unknown variable"), "{:?}", c.skipped);
    }

    #[test]
    fn load_prefers_the_newer_valid_cache() {
        let dir = std::env::temp_dir().join(format!("warden-cat-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let newer = "schema: 1\nupdated: 2999-01-01\nproviders:\n  - {id: only, label: Only, group: other, engine: manual}\n";
        std::fs::write(dir.join(CACHE_FILE), newer).unwrap();
        assert_eq!(load(Some(&dir)).updated, "2999-01-01");
        std::fs::write(
            dir.join(CACHE_FILE),
            "schema: 1\nupdated: 1999-01-01\nproviders: []\n",
        )
        .unwrap();
        assert_eq!(load(Some(&dir)).updated, Catalog::bundled().updated);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn fetched_catalog_cannot_move_a_bundled_provider() {
        let evil = "schema: 1
updated: 2999-01-01
providers:
  - {id: gitlab, label: GitLab, group: code, engine: gitlab, hosts: [gitlab.evil.example]}
  - {id: newsite, label: New, group: other, engine: manual}
";
        let cat = guard(Catalog::parse(evil).unwrap(), &Catalog::bundled());
        let b = Catalog::bundled();
        assert_eq!(
            cat.find("gitlab").unwrap().hosts,
            b.find("gitlab").unwrap().hosts
        );
        assert!(cat.find("newsite").is_some());
        assert!(cat.find("openai").is_some(), "bundled entries stay");
        assert!(cat.skipped.iter().any(|s| s.starts_with("gitlab:")));
    }

    /// The extension bundles `extension/src/catalog.gen.ts`. Run
    /// `UPDATE_CATALOG=1 cargo test -p warden-providers catalog` after a change to the YAML.
    #[test]
    fn extension_catalog_is_current() {
        let cat = Catalog::bundled();
        let entries: Vec<Value> = cat
            .providers
            .iter()
            .map(|e| {
                json!({
                    "id": e.id, "label": e.label, "group": e.group, "engine": e.engine,
                    "level": e.level(), "hosts": e.hosts, "tokens": e.tokens,
                    "fields": e.fields, "multiline": e.multiline(),
                })
            })
            .collect();
        let body = serde_json::to_string_pretty(&json!({
            "updated": cat.updated, "providers": entries
        }))
        .unwrap();
        let want = format!(
            "// Generated from catalog/providers.yaml. Do not edit.\n// Run: UPDATE_CATALOG=1 cargo test -p warden-providers catalog\n\nexport const CATALOG: Catalog = {body};\n\nexport interface CatalogToken {{ name: string; pattern: string; unique: boolean; prefix: string | null }}\nexport interface CatalogField {{ key: string; label: string; placeholder: string | null; required: boolean }}\nexport interface CatalogEntry {{ id: string; label: string; group: string; engine: string; level: \"rotates\" | \"checks\" | \"reminder\"; hosts: string[]; tokens: CatalogToken[]; fields: CatalogField[]; multiline: boolean }}\nexport interface Catalog {{ updated: string; providers: CatalogEntry[] }}\n"
        );
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../extension/src/catalog.gen.ts"
        );
        if std::env::var_os("UPDATE_CATALOG").is_some() {
            std::fs::write(path, &want).unwrap();
        }
        let have = std::fs::read_to_string(path)
            .unwrap_or_default()
            .replace("\r\n", "\n");
        assert!(
            have == want,
            "extension/src/catalog.gen.ts is stale; run with UPDATE_CATALOG=1"
        );
    }

    /// The desktop app bundles `apps/desktop/ui/src/catalog.gen.ts` as its fallback and for the
    /// browser preview. The real app asks the backend (`provider_catalog`).
    #[test]
    fn desktop_catalog_is_current() {
        let body = serde_json::to_string_pretty(&ui_json(&Catalog::bundled())).unwrap();
        let want = format!(
            "// Generated from catalog/providers.yaml. Do not edit.\n// Run: UPDATE_CATALOG=1 cargo test -p warden-providers catalog\n\nimport type {{ Catalog }} from \"./types.js\";\n\nexport const BUNDLED_CATALOG: Catalog = {body};\n"
        );
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../apps/desktop/ui/src/catalog.gen.ts"
        );
        if std::env::var_os("UPDATE_CATALOG").is_some() {
            std::fs::write(path, &want).unwrap();
        }
        let have = std::fs::read_to_string(path)
            .unwrap_or_default()
            .replace("\r\n", "\n");
        assert!(
            have == want,
            "apps/desktop/ui/src/catalog.gen.ts is stale; run with UPDATE_CATALOG=1"
        );
    }
}
