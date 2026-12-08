// Generated from catalog/providers.yaml. Do not edit.
// Run: UPDATE_CATALOG=1 cargo test -p warden-providers catalog

import type { Catalog } from "./types.js";

export const BUNDLED_CATALOG: Catalog = {
  "schema": 1,
  "updated": "2026-12-07",
  "providers": [
    {
      "id": "aws",
      "label": "AWS IAM",
      "group": "cloud",
      "engine": "aws_iam",
      "kind": "aws_iam",
      "level": "rotates",
      "hosts": [
        "aws.amazon.com",
        "amazonaws.com"
      ],
      "admin_rotates": true,
      "derived_creates": true,
      "token_page": "https://console.aws.amazon.com/iam/home#/security_credentials",
      "note": null,
      "fields": [],
      "tokens": [
        {
          "name": "AWS access key and secret",
          "pattern": "AKIA[0-9A-Z]{16}:[A-Za-z0-9/+]{40}",
          "unique": true,
          "prefix": "AKIA"
        }
      ],
      "docs": [
        "https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateAccessKey.html"
      ],
      "sends_to": [],
      "multiline": false
    },
    {
      "id": "azure-entra",
      "label": "Azure Entra app",
      "group": "cloud",
      "engine": "http",
      "kind": "http",
      "level": "rotates",
      "hosts": [
        "entra.microsoft.com",
        "portal.azure.com"
      ],
      "admin_rotates": true,
      "derived_creates": false,
      "token_page": "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade",
      "note": "The app needs the Graph permission Application.ReadWrite.OwnedBy and must be an owner of itself. Warden adds a new client secret and removes the old one. Graph does not say which secret you entered, so remove that first secret by hand after the first rotation.",
      "fields": [
        {
          "key": "tenant_id",
          "label": "Tenant ID",
          "placeholder": "00000000-0000-0000-0000-000000000000",
          "required": true
        },
        {
          "key": "client_id",
          "label": "Application (client) ID",
          "placeholder": "00000000-0000-0000-0000-000000000000",
          "required": true
        },
        {
          "key": "object_id",
          "label": "Application object ID",
          "placeholder": "00000000-0000-0000-0000-000000000000",
          "required": true
        }
      ],
      "tokens": [
        {
          "name": "Entra client secret",
          "pattern": "[a-zA-Z0-9_~.]{3}\\dQ~[a-zA-Z0-9_~.-]{31,34}",
          "unique": true,
          "prefix": null
        }
      ],
      "docs": [
        "https://learn.microsoft.com/en-us/graph/api/application-addpassword",
        "https://learn.microsoft.com/en-us/graph/api/application-removepassword",
        "https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow"
      ],
      "sends_to": [
        "login.microsoftonline.com",
        "graph.microsoft.com"
      ],
      "multiline": false
    },
    {
      "id": "azure-devops",
      "label": "Azure DevOps",
      "group": "cloud",
      "engine": "manual",
      "kind": "manual",
      "level": "reminder",
      "hosts": [
        "dev.azure.com",
        "visualstudio.com"
      ],
      "admin_rotates": false,
      "derived_creates": false,
      "token_page": "https://dev.azure.com/",
      "note": "Open your organization, then User settings > Personal access tokens.",
      "fields": [],
      "tokens": [],
      "docs": [],
      "sends_to": [],
      "multiline": false
    },
    {
      "id": "azure-ai",
      "label": "Azure AI key",
      "group": "cloud",
      "engine": "manual",
      "kind": "manual",
      "level": "reminder",
      "hosts": [
        "portal.azure.com",
        "ai.azure.com"
      ],
      "admin_rotates": false,
      "derived_creates": false,
      "token_page": "https://portal.azure.com/",
      "note": "Open the resource, then Keys and Endpoint. Regenerate the standby key.",
      "fields": [],
      "tokens": [],
      "docs": [],
      "sends_to": [],
      "multiline": false
    },
    {
      "id": "gcp-service-account",
      "label": "GCP service account",
      "group": "cloud",
      "engine": "http",
      "kind": "http",
      "level": "rotates",
      "hosts": [
        "console.cloud.google.com"
      ],
      "admin_rotates": true,
      "derived_creates": false,
      "token_page": "https://console.cloud.google.com/iam-admin/serviceaccounts",
      "note": "Paste the whole JSON key file. The service account needs iam.serviceAccountKeys.create and .delete on itself (role Service Account Key Admin).",
      "fields": [],
      "tokens": [],
      "docs": [
        "https://cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts.keys/create",
        "https://cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts.keys/delete",
        "https://developers.google.com/identity/protocols/oauth2/service-account"
      ],
      "sends_to": [
        "oauth2.googleapis.com",
        "iam.googleapis.com"
      ],
      "multiline": true
    },
    {
      "id": "gcp-api-key",
      "label": "GCP API key",
      "group": "cloud",
      "engine": "manual",
      "kind": "manual",
      "level": "reminder",
      "hosts": [
        "console.cloud.google.com"
      ],
      "admin_rotates": false,
      "derived_creates": false,
      "token_page": "https://console.cloud.google.com/apis/credentials",
      "note": null,
      "fields": [],
      "tokens": [
        {
          "name": "Google API key",
          "pattern": "AIza[\\w-]{35}",
          "unique": false,
          "prefix": "AIza"
        }
      ],
      "docs": [],
      "sends_to": [],
      "multiline": false
    },
    {
      "id": "cloudflare",
      "label": "Cloudflare",
      "group": "cloud",
      "engine": "cloudflare",
      "kind": "cloudflare",
      "level": "rotates",
      "hosts": [
        "dash.cloudflare.com"
      ],
      "admin_rotates": true,
      "derived_creates": true,
      "token_page": "https://dash.cloudflare.com/profile/api-tokens",
      "note": null,
      "fields": [],
      "tokens": [
        {
          "name": "Cloudflare API token",
          "pattern": "[A-Za-z0-9_-]{40}",
          "unique": false,
          "prefix": null
        }
      ],
      "docs": [
        "https://developers.cloudflare.com/api/resources/user/subresources/tokens/"
      ],
      "sends_to": [],
      "multiline": false
    },
    {
      "id": "gitlab",
      "label": "GitLab",
      "group": "code",
      "engine": "gitlab",
      "kind": "git_lab",
      "level": "rotates",
      "hosts": [
        "gitlab.com"
      ],
      "admin_rotates": true,
      "derived_creates": true,
      "token_page": "https://gitlab.com/-/user_settings/personal_access_tokens",
      "note": null,
      "fields": [
        {
          "key": "base_url",
          "label": "Server API URL",
          "placeholder": "https://gitlab.com/api/v4",
          "required": false
        }
      ],
      "tokens": [
        {
          "name": "GitLab access token",
          "pattern": "glpat-[A-Za-z0-9_-]{20,}(\\.[0-9a-z]{2}\\.[0-9a-z]{6,12})?",
          "unique": true,
          "prefix": "glpat-"
        }
      ],
      "docs": [
        "https://docs.gitlab.com/api/personal_access_tokens/"
      ],
      "sends_to": [],
      "multiline": false
    },
    {
      "id": "github",
      "label": "GitHub",
      "group": "code",
      "engine": "manual",
      "kind": "manual",
      "level": "reminder",
      "hosts": [
        "github.com"
      ],
      "admin_rotates": false,
      "derived_creates": false,
      "token_page": "https://github.com/settings/tokens",
      "note": "GitHub has no API that makes personal access tokens. Warden reminds you before the end date.",
      "fields": [],
      "tokens": [
        {
          "name": "GitHub personal access token",
          "pattern": "ghp_[A-Za-z0-9]{36}",
          "unique": true,
          "prefix": "ghp_"
        },
        {
          "name": "GitHub fine-grained token",
          "pattern": "github_pat_[A-Za-z0-9_]{50,}",
          "unique": true,
          "prefix": "github_pat_"
        }
      ],
      "docs": [],
      "sends_to": [],
      "multiline": false
    },
    {
      "id": "openai",
      "label": "OpenAI",
      "group": "ai",
      "engine": "openai",
      "kind": "open_ai",
      "level": "rotates",
      "hosts": [
        "openai.com"
      ],
      "admin_rotates": true,
      "derived_creates": true,
      "token_page": "https://platform.openai.com/settings/organization/admin-keys",
      "note": "Rotation needs an admin key. A project key gets a reminder only.",
      "fields": [
        {
          "key": "project_id",
          "label": "Project ID (for derived keys)",
          "placeholder": "proj_abc123",
          "required": false
        }
      ],
      "tokens": [
        {
          "name": "OpenAI admin key",
          "pattern": "sk-admin-[A-Za-z0-9_-]{20,}",
          "unique": true,
          "prefix": "sk-admin-"
        },
        {
          "name": "OpenAI project key",
          "pattern": "sk-proj-[A-Za-z0-9_-]{20,}",
          "unique": true,
          "prefix": "sk-proj-"
        },
        {
          "name": "OpenAI service account key",
          "pattern": "sk-svcacct-[A-Za-z0-9_-]{20,}",
          "unique": true,
          "prefix": "sk-svcacct-"
        },
        {
          "name": "OpenAI API key",
          "pattern": "sk-[A-Za-z0-9_-]{20,}",
          "unique": false,
          "prefix": "sk-"
        }
      ],
      "docs": [
        "https://developers.openai.com/api/reference/resources/organization/subresources/admin_api_keys"
      ],
      "sends_to": [],
      "multiline": false
    },
    {
      "id": "anthropic",
      "label": "Anthropic (Claude)",
      "group": "ai",
      "engine": "http",
      "kind": "http",
      "level": "checks",
      "hosts": [
        "platform.claude.com",
        "console.anthropic.com"
      ],
      "admin_rotates": false,
      "derived_creates": false,
      "token_page": "https://platform.claude.com/keys/api-keys",
      "note": "The Admin API cannot make keys. Warden checks the key and reminds you to renew it.",
      "fields": [],
      "tokens": [
        {
          "name": "Anthropic API key",
          "pattern": "sk-ant-api03-[a-zA-Z0-9_-]{93}AA",
          "unique": true,
          "prefix": "sk-ant-api03-"
        }
      ],
      "docs": [
        "https://platform.claude.com/docs/en/api/overview",
        "https://platform.claude.com/docs/en/api/models/list"
      ],
      "sends_to": [
        "api.anthropic.com"
      ],
      "multiline": false
    },
    {
      "id": "openrouter",
      "label": "OpenRouter",
      "group": "ai",
      "engine": "http",
      "kind": "http",
      "level": "rotates",
      "hosts": [
        "openrouter.ai"
      ],
      "admin_rotates": false,
      "derived_creates": true,
      "token_page": "https://openrouter.ai/settings/keys",
      "note": "Add a management key as the admin token. Warden makes API keys with it and deletes the old ones. A management key cannot rotate itself.",
      "fields": [],
      "tokens": [],
      "docs": [
        "https://openrouter.ai/docs/guides/overview/auth/management-api-keys",
        "https://openrouter.ai/docs/api-reference/api-keys/create-api-key"
      ],
      "sends_to": [
        "openrouter.ai"
      ],
      "multiline": false
    },
    {
      "id": "groq",
      "label": "Groq",
      "group": "ai",
      "engine": "http",
      "kind": "http",
      "level": "checks",
      "hosts": [
        "console.groq.com"
      ],
      "admin_rotates": false,
      "derived_creates": false,
      "token_page": "https://console.groq.com/keys",
      "note": null,
      "fields": [],
      "tokens": [],
      "docs": [
        "https://console.groq.com/docs/api-reference"
      ],
      "sends_to": [
        "api.groq.com"
      ],
      "multiline": false
    },
    {
      "id": "replicate",
      "label": "Replicate",
      "group": "ai",
      "engine": "http",
      "kind": "http",
      "level": "checks",
      "hosts": [
        "replicate.com"
      ],
      "admin_rotates": false,
      "derived_creates": false,
      "token_page": "https://replicate.com/account/api-tokens",
      "note": null,
      "fields": [],
      "tokens": [],
      "docs": [
        "https://replicate.com/docs/reference/http"
      ],
      "sends_to": [
        "api.replicate.com"
      ],
      "multiline": false
    },
    {
      "id": "gemini",
      "label": "Google Gemini",
      "group": "ai",
      "engine": "manual",
      "kind": "manual",
      "level": "reminder",
      "hosts": [
        "aistudio.google.com"
      ],
      "admin_rotates": false,
      "derived_creates": false,
      "token_page": "https://aistudio.google.com/apikey",
      "note": null,
      "fields": [],
      "tokens": [
        {
          "name": "Gemini API key",
          "pattern": "AIza[\\w-]{35}",
          "unique": false,
          "prefix": "AIza"
        }
      ],
      "docs": [],
      "sends_to": [],
      "multiline": false
    },
    {
      "id": "huggingface",
      "label": "Hugging Face",
      "group": "ai",
      "engine": "manual",
      "kind": "manual",
      "level": "reminder",
      "hosts": [
        "huggingface.co"
      ],
      "admin_rotates": false,
      "derived_creates": false,
      "token_page": "https://huggingface.co/settings/tokens",
      "note": null,
      "fields": [],
      "tokens": [
        {
          "name": "Hugging Face token",
          "pattern": "hf_[a-zA-Z]{34}",
          "unique": true,
          "prefix": "hf_"
        },
        {
          "name": "Hugging Face org token",
          "pattern": "api_org_[a-zA-Z]{34}",
          "unique": true,
          "prefix": "api_org_"
        }
      ],
      "docs": [],
      "sends_to": [],
      "multiline": false
    },
    {
      "id": "mistral",
      "label": "Mistral",
      "group": "ai",
      "engine": "manual",
      "kind": "manual",
      "level": "reminder",
      "hosts": [
        "console.mistral.ai"
      ],
      "admin_rotates": false,
      "derived_creates": false,
      "token_page": "https://console.mistral.ai/",
      "note": null,
      "fields": [],
      "tokens": [],
      "docs": [],
      "sends_to": [],
      "multiline": false
    },
    {
      "id": "xai",
      "label": "xAI (Grok)",
      "group": "ai",
      "engine": "manual",
      "kind": "manual",
      "level": "reminder",
      "hosts": [
        "console.x.ai"
      ],
      "admin_rotates": false,
      "derived_creates": false,
      "token_page": "https://console.x.ai/",
      "note": null,
      "fields": [],
      "tokens": [],
      "docs": [],
      "sends_to": [],
      "multiline": false
    },
    {
      "id": "perplexity",
      "label": "Perplexity",
      "group": "ai",
      "engine": "manual",
      "kind": "manual",
      "level": "reminder",
      "hosts": [
        "perplexity.ai"
      ],
      "admin_rotates": false,
      "derived_creates": false,
      "token_page": null,
      "note": null,
      "fields": [],
      "tokens": [
        {
          "name": "Perplexity API key",
          "pattern": "pplx-[a-zA-Z0-9]{48}",
          "unique": true,
          "prefix": "pplx-"
        }
      ],
      "docs": [],
      "sends_to": [],
      "multiline": false
    },
    {
      "id": "deepseek",
      "label": "DeepSeek",
      "group": "ai",
      "engine": "manual",
      "kind": "manual",
      "level": "reminder",
      "hosts": [
        "platform.deepseek.com"
      ],
      "admin_rotates": false,
      "derived_creates": false,
      "token_page": "https://platform.deepseek.com/api_keys",
      "note": null,
      "fields": [],
      "tokens": [],
      "docs": [],
      "sends_to": [],
      "multiline": false
    },
    {
      "id": "cohere",
      "label": "Cohere",
      "group": "ai",
      "engine": "manual",
      "kind": "manual",
      "level": "reminder",
      "hosts": [
        "dashboard.cohere.com"
      ],
      "admin_rotates": false,
      "derived_creates": false,
      "token_page": "https://dashboard.cohere.com/api-keys",
      "note": null,
      "fields": [],
      "tokens": [],
      "docs": [],
      "sends_to": [],
      "multiline": false
    },
    {
      "id": "together",
      "label": "Together AI",
      "group": "ai",
      "engine": "manual",
      "kind": "manual",
      "level": "reminder",
      "hosts": [
        "api.together.ai",
        "together.ai"
      ],
      "admin_rotates": false,
      "derived_creates": false,
      "token_page": null,
      "note": null,
      "fields": [],
      "tokens": [],
      "docs": [],
      "sends_to": [],
      "multiline": false
    },
    {
      "id": "command",
      "label": "Command (script)",
      "group": "other",
      "engine": "command",
      "kind": "command",
      "level": "rotates",
      "hosts": [],
      "admin_rotates": true,
      "derived_creates": true,
      "token_page": null,
      "note": "Your own scripts verify, rotate and revoke the token.",
      "fields": [],
      "tokens": [],
      "docs": [],
      "sends_to": [],
      "multiline": false
    },
    {
      "id": "manual",
      "label": "Other site",
      "group": "other",
      "engine": "manual",
      "kind": "manual",
      "level": "reminder",
      "hosts": [],
      "admin_rotates": false,
      "derived_creates": false,
      "token_page": null,
      "note": null,
      "fields": [],
      "tokens": [],
      "docs": [],
      "sends_to": [],
      "multiline": false
    }
  ]
};
