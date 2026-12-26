# Provider catalog

`providers.yaml` lists every token site that Warden knows. One file drives three parts:

| Part | Uses |
|---|---|
| Daemon (`awd`, service) | `engine`, `http` (the API calls), `tokens` + `hosts` (checks before it sends a token) |
| Desktop app | `label`, `group`, `fields`, `note`, `token_page`; the provider list in "New token" |
| Browser extension | `hosts`, `tokens` (finds tokens on the page); `label`, `group`, `fields` (the form) |

## How an update reaches users

1. Change `providers.yaml` and raise `updated`.
2. Run `UPDATE_CATALOG=1 cargo test -p warden-providers catalog`. It regenerates
   `extension/src/catalog.gen.ts` and `apps/desktop/ui/src/catalog.gen.ts`.
3. Merge to `main`. Users get the new list with `awd catalog update` or
   "Check for new providers" in the app. The next release bundles it.

An item keeps a copy of its recipe. A catalog update changes new items only.

## Add a provider that can rotate

```yaml
  - id: example            # lowercase, digits, -
    label: Example
    group: ai              # cloud | code | ai | other
    engine: http
    hosts: [console.example.com]
    token_page: https://console.example.com/keys
    docs: [https://docs.example.com/api/keys]     # official docs that confirm every call
    tokens:
      - {name: Example key, pattern: 'ex_[A-Za-z0-9]{40}', unique: true, prefix: ex_}
    fields:
      - {key: org_id, label: Organization ID, required: true}
    http:
      base_url: https://api.example.com
      auth: {type: header, name: Authorization}   # value defaults to "Bearer {{secret}}"
      naming: true                                # new tokens get the aivw_ name
      verify: {method: GET, path: /v1/me}
      rotate:                                     # the token makes its own successor
        method: POST
        path: /v1/orgs/{{config.org_id}}/keys
        body: {name: '{{name}}', expires_at: '{{expires_at}}'}
        value: /key                               # JSON pointer to the new secret
        id: /id                                   # JSON pointer to the new key id
        expires_at: /expires_at
      revoke: {method: DELETE, path: '/v1/orgs/{{config.org_id}}/keys/{{id}}'}
```

- `rotate`: the token creates its successor; Warden then revokes the old one with the new one.
- `create`: an admin token creates a derived token (OpenRouter management key).
- `class: atomic_swap`: the provider kills the old token at once.
- `auth` types: `header`, `oauth2_client_credentials` (Azure), `google_service_account`.
- Variables: `name`, `id`, `expires_at`, `expires_date`, `expires_in_seconds`,
  `expires_in_days`, `config.<field>`, and `sa.client_email`, `sa.private_key_id`,
  `sa.project_id` for Google. `{{secret}}` works only in `auth`.

## Rules

- Add a call only when the official docs confirm it. Otherwise use `engine: manual`.
- Every URL uses https. Warden follows no redirects.
- A pattern without `unique: true` counts only on the provider `hosts`. The daemon sends a
  captured token to a provider only when the host or a unique pattern confirms it.
- Patterns: no anchors, no lookaround (Rust `regex` and JavaScript must both read them).
- Check before a merge: `awd catalog show <id>` and `cargo test -p warden-providers`.
