// Generated from catalog/providers.yaml. Do not edit.
// Run: UPDATE_CATALOG=1 cargo test -p warden-providers catalog

export const CATALOG: Catalog = {
  "updated": "2026-12-07",
  "providers": [
    {
      "id": "aws",
      "label": "AWS IAM",
      "group": "cloud",
      "engine": "aws_iam",
      "level": "rotates",
      "hosts": [
        "aws.amazon.com",
        "amazonaws.com"
      ],
      "tokens": [
        {
          "name": "AWS access key and secret",
          "pattern": "AKIA[0-9A-Z]{16}:[A-Za-z0-9/+]{40}",
          "unique": true,
          "prefix": "AKIA"
        }
      ],
      "fields": [],
      "multiline": false
    },
    {
      "id": "azure-entra",
      "label": "Azure Entra app",
      "group": "cloud",
      "engine": "http",
      "level": "rotates",
      "hosts": [
        "entra.microsoft.com",
        "portal.azure.com"
      ],
      "tokens": [
        {
          "name": "Entra client secret",
          "pattern": "[a-zA-Z0-9_~.]{3}\\dQ~[a-zA-Z0-9_~.-]{31,34}",
          "unique": true,
          "prefix": null
        }
      ],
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
      "multiline": false
    },
    {
      "id": "azure-devops",
      "label": "Azure DevOps",
      "group": "cloud",
      "engine": "manual",
      "level": "reminder",
      "hosts": [
        "dev.azure.com",
        "visualstudio.com"
      ],
      "tokens": [],
      "fields": [],
      "multiline": false
    },
    {
      "id": "azure-ai",
      "label": "Azure AI key",
      "group": "cloud",
      "engine": "manual",
      "level": "reminder",
      "hosts": [
        "portal.azure.com",
        "ai.azure.com"
      ],
      "tokens": [],
      "fields": [],
      "multiline": false
    },
    {
      "id": "gcp-service-account",
      "label": "GCP service account",
      "group": "cloud",
      "engine": "http",
      "level": "rotates",
      "hosts": [
        "console.cloud.google.com"
      ],
      "tokens": [],
      "fields": [],
      "multiline": true
    },
    {
      "id": "gcp-api-key",
      "label": "GCP API key",
      "group": "cloud",
      "engine": "manual",
      "level": "reminder",
      "hosts": [
        "console.cloud.google.com"
      ],
      "tokens": [
        {
          "name": "Google API key",
          "pattern": "AIza[\\w-]{35}",
          "unique": false,
          "prefix": "AIza"
        }
      ],
      "fields": [],
      "multiline": false
    },
    {
      "id": "cloudflare",
      "label": "Cloudflare",
      "group": "cloud",
      "engine": "cloudflare",
      "level": "rotates",
      "hosts": [
        "dash.cloudflare.com"
      ],
      "tokens": [
        {
          "name": "Cloudflare API token",
          "pattern": "[A-Za-z0-9_-]{40}",
          "unique": false,
          "prefix": null
        }
      ],
      "fields": [],
      "multiline": false
    },
    {
      "id": "gitlab",
      "label": "GitLab",
      "group": "code",
      "engine": "gitlab",
      "level": "rotates",
      "hosts": [
        "gitlab.com"
      ],
      "tokens": [
        {
          "name": "GitLab access token",
          "pattern": "glpat-[A-Za-z0-9_-]{20,}(\\.[0-9a-z]{2}\\.[0-9a-z]{6,12})?",
          "unique": true,
          "prefix": "glpat-"
        }
      ],
      "fields": [
        {
          "key": "base_url",
          "label": "Server API URL",
          "placeholder": "https://gitlab.com/api/v4",
          "required": false
        }
      ],
      "multiline": false
    },
    {
      "id": "github",
      "label": "GitHub",
      "group": "code",
      "engine": "manual",
      "level": "reminder",
      "hosts": [
        "github.com"
      ],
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
      "fields": [],
      "multiline": false
    },
    {
      "id": "openai",
      "label": "OpenAI",
      "group": "ai",
      "engine": "openai",
      "level": "rotates",
      "hosts": [
        "openai.com"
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
      "fields": [
        {
          "key": "project_id",
          "label": "Project ID (for derived keys)",
          "placeholder": "proj_abc123",
          "required": false
        }
      ],
      "multiline": false
    },
    {
      "id": "anthropic",
      "label": "Anthropic (Claude)",
      "group": "ai",
      "engine": "http",
      "level": "checks",
      "hosts": [
        "platform.claude.com",
        "console.anthropic.com"
      ],
      "tokens": [
        {
          "name": "Anthropic API key",
          "pattern": "sk-ant-api03-[a-zA-Z0-9_-]{93}AA",
          "unique": true,
          "prefix": "sk-ant-api03-"
        }
      ],
      "fields": [],
      "multiline": false
    },
    {
      "id": "openrouter",
      "label": "OpenRouter",
      "group": "ai",
      "engine": "http",
      "level": "rotates",
      "hosts": [
        "openrouter.ai"
      ],
      "tokens": [],
      "fields": [],
      "multiline": false
    },
    {
      "id": "groq",
      "label": "Groq",
      "group": "ai",
      "engine": "http",
      "level": "checks",
      "hosts": [
        "console.groq.com"
      ],
      "tokens": [],
      "fields": [],
      "multiline": false
    },
    {
      "id": "replicate",
      "label": "Replicate",
      "group": "ai",
      "engine": "http",
      "level": "checks",
      "hosts": [
        "replicate.com"
      ],
      "tokens": [],
      "fields": [],
      "multiline": false
    },
    {
      "id": "gemini",
      "label": "Google Gemini",
      "group": "ai",
      "engine": "manual",
      "level": "reminder",
      "hosts": [
        "aistudio.google.com"
      ],
      "tokens": [
        {
          "name": "Gemini API key",
          "pattern": "AIza[\\w-]{35}",
          "unique": false,
          "prefix": "AIza"
        }
      ],
      "fields": [],
      "multiline": false
    },
    {
      "id": "huggingface",
      "label": "Hugging Face",
      "group": "ai",
      "engine": "manual",
      "level": "reminder",
      "hosts": [
        "huggingface.co"
      ],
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
      "fields": [],
      "multiline": false
    },
    {
      "id": "mistral",
      "label": "Mistral",
      "group": "ai",
      "engine": "manual",
      "level": "reminder",
      "hosts": [
        "console.mistral.ai"
      ],
      "tokens": [],
      "fields": [],
      "multiline": false
    },
    {
      "id": "xai",
      "label": "xAI (Grok)",
      "group": "ai",
      "engine": "manual",
      "level": "reminder",
      "hosts": [
        "console.x.ai"
      ],
      "tokens": [],
      "fields": [],
      "multiline": false
    },
    {
      "id": "perplexity",
      "label": "Perplexity",
      "group": "ai",
      "engine": "manual",
      "level": "reminder",
      "hosts": [
        "perplexity.ai"
      ],
      "tokens": [
        {
          "name": "Perplexity API key",
          "pattern": "pplx-[a-zA-Z0-9]{48}",
          "unique": true,
          "prefix": "pplx-"
        }
      ],
      "fields": [],
      "multiline": false
    },
    {
      "id": "deepseek",
      "label": "DeepSeek",
      "group": "ai",
      "engine": "manual",
      "level": "reminder",
      "hosts": [
        "platform.deepseek.com"
      ],
      "tokens": [],
      "fields": [],
      "multiline": false
    },
    {
      "id": "cohere",
      "label": "Cohere",
      "group": "ai",
      "engine": "manual",
      "level": "reminder",
      "hosts": [
        "dashboard.cohere.com"
      ],
      "tokens": [],
      "fields": [],
      "multiline": false
    },
    {
      "id": "together",
      "label": "Together AI",
      "group": "ai",
      "engine": "manual",
      "level": "reminder",
      "hosts": [
        "api.together.ai",
        "together.ai"
      ],
      "tokens": [],
      "fields": [],
      "multiline": false
    },
    {
      "id": "command",
      "label": "Command (script)",
      "group": "other",
      "engine": "command",
      "level": "rotates",
      "hosts": [],
      "tokens": [],
      "fields": [],
      "multiline": false
    },
    {
      "id": "manual",
      "label": "Other site",
      "group": "other",
      "engine": "manual",
      "level": "reminder",
      "hosts": [],
      "tokens": [],
      "fields": [],
      "multiline": false
    }
  ]
};

export interface CatalogToken { name: string; pattern: string; unique: boolean; prefix: string | null }
export interface CatalogField { key: string; label: string; placeholder: string | null; required: boolean }
export interface CatalogEntry { id: string; label: string; group: string; engine: string; level: "rotates" | "checks" | "reminder"; hosts: string[]; tokens: CatalogToken[]; fields: CatalogField[]; multiline: boolean }
export interface Catalog { updated: string; providers: CatalogEntry[] }
