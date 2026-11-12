use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Configuration for AI-assisted remediation.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct AiConfig {
    /// AI provider to use. Supported: "openai", "ollama".
    #[serde(default = "default_provider")]
    pub provider: String,

    /// Model name to request from the provider.
    #[serde(default = "default_model")]
    pub model: String,

    /// API key, required for remote providers such as OpenAI.
    #[serde(default)]
    pub api_key: Option<String>,

    /// Base URL for the provider's chat completions endpoint.
    #[serde(default = "default_base_url")]
    pub base_url: String,

    /// Request timeout in seconds.
    #[serde(default = "default_timeout")]
    pub timeout: u64,

    /// Additional provider-specific parameters.
    #[serde(default)]
    pub parameters: HashMap<String, serde_json::Value>,

    /// Fixed response used when `provider = "mock"`. Parsed as fix + explanation.
    #[serde(default)]
    pub mock_response: Option<String>,

    /// Optional fallback provider used when the primary provider fails.
    #[serde(default)]
    pub fallback_provider: Option<String>,

    /// Model to request from the fallback provider.
    #[serde(default)]
    pub fallback_model: Option<String>,

    /// API key for the fallback provider.
    #[serde(default)]
    pub fallback_api_key: Option<String>,

    /// Base URL for the fallback provider.
    #[serde(default)]
    pub fallback_base_url: Option<String>,

    /// Timeout for the fallback provider.
    #[serde(default = "default_timeout")]
    pub fallback_timeout: u64,

    /// Extra parameters for the fallback provider.
    #[serde(default)]
    pub fallback_parameters: HashMap<String, serde_json::Value>,

    /// Fixed response for the fallback mock provider.
    #[serde(default)]
    pub fallback_mock_response: Option<String>,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            provider: default_provider(),
            model: default_model(),
            api_key: None,
            base_url: default_base_url(),
            timeout: default_timeout(),
            parameters: HashMap::new(),
            mock_response: None,
            fallback_provider: None,
            fallback_model: None,
            fallback_api_key: None,
            fallback_base_url: None,
            fallback_timeout: default_timeout(),
            fallback_parameters: HashMap::new(),
            fallback_mock_response: None,
        }
    }
}

fn default_provider() -> String {
    "ollama".to_string()
}

fn default_model() -> String {
    "codellama".to_string()
}

fn default_base_url() -> String {
    "http://localhost:11434/v1".to_string()
}

fn default_timeout() -> u64 {
    60
}

/// Context about a finding that is sent to the AI provider.
#[derive(Debug, Clone, Default)]
pub struct FindingContext<'a> {
    pub rule_id: &'a str,
    pub short_id: &'a str,
    pub severity: &'a str,
    pub confidence: &'a str,
    pub cwe: Option<&'a str>,
    pub message: &'a str,
    pub attack: &'a str,
    pub help: &'a str,
    pub snippet: &'a str,
    pub language: &'a str,
}

/// Suggestion returned by an AI provider.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AiSuggestion {
    pub fix: Option<String>,
    pub explanation: Option<String>,
}

/// Trait implemented by AI providers (OpenAI, Ollama, mock for tests).
pub trait AiProvider: Send + Sync + std::fmt::Debug {
    /// Ask the provider to suggest a fix and/or explanation for a finding.
    fn suggest(&self, context: &FindingContext<'_>) -> anyhow::Result<AiSuggestion>;
}

/// Create a provider from the given configuration.
pub fn provider_from_config(config: &AiConfig) -> anyhow::Result<Box<dyn AiProvider>> {
    let primary = build_provider(config)?;
    if let Some(fallback_config) = config.fallback_config() {
        let fallback = build_provider(&fallback_config)?;
        Ok(Box::new(FallbackAiProvider::new(primary, fallback)))
    } else {
        Ok(primary)
    }
}

fn build_provider(config: &AiConfig) -> anyhow::Result<Box<dyn AiProvider>> {
    match config.provider.as_str() {
        "ollama" | "openai" => Ok(Box::new(HttpAiProvider::new(config.clone()))),
        "mock" => {
            let suggestion = config
                .mock_response
                .as_deref()
                .map(parse_suggestion)
                .unwrap_or_default();
            Ok(Box::new(MockAiProvider::new(suggestion)))
        }
        other => Err(anyhow::anyhow!("unknown AI provider: {other}")),
    }
}

impl AiConfig {
    /// Build a fallback configuration, inheriting unset fields from the primary config.
    pub fn fallback_config(&self) -> Option<AiConfig> {
        let provider = self.fallback_provider.as_ref()?;
        Some(AiConfig {
            provider: provider.clone(),
            model: self
                .fallback_model
                .clone()
                .unwrap_or_else(|| self.model.clone()),
            api_key: self
                .fallback_api_key
                .clone()
                .or_else(|| self.api_key.clone()),
            base_url: self
                .fallback_base_url
                .clone()
                .unwrap_or_else(|| default_base_url_for_provider(provider)),
            timeout: self.fallback_timeout,
            parameters: if self.fallback_parameters.is_empty() {
                self.parameters.clone()
            } else {
                self.fallback_parameters.clone()
            },
            mock_response: self.fallback_mock_response.clone().or_else(|| {
                if provider == "mock" {
                    self.mock_response.clone()
                } else {
                    None
                }
            }),
            fallback_provider: None,
            fallback_model: None,
            fallback_api_key: None,
            fallback_base_url: None,
            fallback_timeout: default_timeout(),
            fallback_parameters: HashMap::new(),
            fallback_mock_response: None,
        })
    }
}

fn default_base_url_for_provider(provider: &str) -> String {
    match provider {
        "openai" => "https://api.openai.com/v1".to_string(),
        _ => "http://localhost:11434/v1".to_string(),
    }
}

/// Provider that tries the primary provider first and falls back on failure.
#[derive(Debug)]
pub struct FallbackAiProvider {
    primary: Box<dyn AiProvider>,
    fallback: Box<dyn AiProvider>,
}

impl FallbackAiProvider {
    pub fn new(primary: Box<dyn AiProvider>, fallback: Box<dyn AiProvider>) -> Self {
        Self { primary, fallback }
    }
}

impl AiProvider for FallbackAiProvider {
    fn suggest(&self, context: &FindingContext<'_>) -> anyhow::Result<AiSuggestion> {
        match self.primary.suggest(context) {
            Ok(suggestion) => Ok(suggestion),
            Err(primary_error) => match self.fallback.suggest(context) {
                Ok(suggestion) => Ok(suggestion),
                Err(fallback_error) => Err(anyhow::anyhow!(
                    "primary provider failed: {primary_error}; fallback provider failed: {fallback_error}"
                )),
            },
        }
    }
}

/// HTTP-based provider that speaks the OpenAI chat-completions protocol.
/// Works with OpenAI, Ollama, and any other compatible endpoint.
#[derive(Debug, Clone)]
pub struct HttpAiProvider {
    config: AiConfig,
}

impl HttpAiProvider {
    pub fn new(config: AiConfig) -> Self {
        Self { config }
    }
}

impl AiProvider for HttpAiProvider {
    fn suggest(&self, context: &FindingContext<'_>) -> anyhow::Result<AiSuggestion> {
        let prompt = build_prompt(context);
        let request = ChatRequest {
            model: &self.config.model,
            messages: vec![Message {
                role: "user",
                content: &prompt,
            }],
            extra: self.config.parameters.clone(),
        };

        let response = post_chat(
            &self.config.base_url,
            &request,
            self.config.api_key.as_deref(),
            self.config.timeout,
        )?;

        let content = response
            .choices
            .into_iter()
            .next()
            .map(|choice| choice.message.content)
            .unwrap_or_default();

        let suggestion = parse_suggestion(&content);
        if suggestion.fix.is_none() && suggestion.explanation.is_none() {
            return Err(anyhow::anyhow!(
                "AI response did not contain a usable suggestion"
            ));
        }

        Ok(suggestion)
    }
}

#[derive(Debug, Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    messages: Vec<Message<'a>>,
    #[serde(flatten)]
    extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Serialize)]
struct Message<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Debug, Deserialize)]
struct ChatResponse {
    choices: Vec<Choice>,
}

#[derive(Debug, Deserialize)]
struct Choice {
    message: ResponseMessage,
}

#[derive(Debug, Deserialize)]
struct ResponseMessage {
    content: String,
}

fn post_chat(
    base_url: &str,
    request: &ChatRequest<'_>,
    api_key: Option<&str>,
    timeout: u64,
) -> anyhow::Result<ChatResponse> {
    const MAX_RETRIES: u32 = 3;

    let url = format!("{base_url}/chat/completions");
    let body = serde_json::to_string(request)?;

    let mut last_error = None;

    for attempt in 0..MAX_RETRIES {
        let mut req = ureq::post(&url)
            .timeout(std::time::Duration::from_secs(timeout))
            .set("Content-Type", "application/json");

        if let Some(key) = api_key {
            req = req.set("Authorization", &format!("Bearer {key}"));
        }

        match req.send_string(&body) {
            Ok(response) => {
                let text = response.into_string()?;
                return Ok(serde_json::from_str(&text)?);
            }
            Err(ureq::Error::Status(code, response)) => {
                let message = response
                    .into_string()
                    .unwrap_or_else(|_| format!("HTTP {code}"));
                if code >= 500 {
                    last_error = Some(anyhow::anyhow!("server error {code}: {message}"));
                    std::thread::sleep(std::time::Duration::from_secs(1 << attempt));
                } else {
                    return Err(anyhow::anyhow!("HTTP {code}: {message}"));
                }
            }
            Err(ureq::Error::Transport(error)) => {
                last_error = Some(anyhow::anyhow!("transport error: {error}"));
                std::thread::sleep(std::time::Duration::from_secs(1 << attempt));
            }
        }
    }

    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("failed to contact AI provider")))
}

fn build_prompt(context: &FindingContext<'_>) -> String {
    let cwe = context
        .cwe
        .map(|cwe| format!(" (CWE: {cwe})"))
        .unwrap_or_default();
    format!(
        "You are a Rust cryptographic code reviewer. A static analysis tool found the following issue:\n\n\
         Rule: {} ({}){}\n\
         Severity: {}\n\
         Confidence: {}\n\
         Message: {}\n\
         Attack: {}\n\
         Help: {}\n\n\
         Affected code:\n```rust\n{}\n```\n\n\
         Provide a concise explanation of why this is a problem and a concrete Rust code fix. \
         Format your answer with a short explanation followed by a fenced Rust code block containing the replacement code.",
        context.rule_id,
        context.short_id,
        cwe,
        context.severity,
        context.confidence,
        context.message,
        context.attack,
        context.help,
        context.snippet
    )
}

fn parse_suggestion(content: &str) -> AiSuggestion {
    let mut explanation = content.trim().to_string();
    let mut fix = None;

    if let Some(start) = content.find("```rust") {
        let after_start = &content[start + 7..];
        if let Some(end) = after_start.find("```") {
            let block = after_start[..end].trim();
            fix = Some(block.to_string());
            // Remove the fenced block from the explanation.
            explanation = content[..start].trim().to_string();
        }
    } else if let Some(start) = content.find("```") {
        let after_start = &content[start + 3..];
        if let Some(end) = after_start.find("```") {
            let block = after_start[..end].trim();
            fix = Some(block.to_string());
            explanation = content[..start].trim().to_string();
        }
    }

    let explanation = if explanation.is_empty() {
        None
    } else {
        Some(explanation)
    };

    AiSuggestion { fix, explanation }
}

/// Deterministic AI provider for tests.
#[derive(Debug, Clone, Default)]
pub struct MockAiProvider {
    pub suggestion: AiSuggestion,
}

impl MockAiProvider {
    pub fn new(suggestion: AiSuggestion) -> Self {
        Self { suggestion }
    }
}

impl AiProvider for MockAiProvider {
    fn suggest(&self, _context: &FindingContext<'_>) -> anyhow::Result<AiSuggestion> {
        Ok(self.suggestion.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ai_config_defaults_to_local_ollama() {
        let config: AiConfig = toml::from_str("").unwrap();
        assert_eq!(config.provider, "ollama");
        assert_eq!(config.model, "codellama");
        assert_eq!(config.base_url, "http://localhost:11434/v1");
        assert_eq!(config.timeout, 60);
        assert!(config.api_key.is_none());
    }

    #[test]
    fn ai_config_reads_openai_settings() {
        let config: AiConfig = toml::from_str(
            r#"
provider = "openai"
model = "gpt-4o-mini"
api_key = "sk-test"
base_url = "https://api.openai.com/v1"
timeout = 30
"#,
        )
        .unwrap();
        assert_eq!(config.provider, "openai");
        assert_eq!(config.model, "gpt-4o-mini");
        assert_eq!(config.api_key.as_deref(), Some("sk-test"));
        assert_eq!(config.base_url, "https://api.openai.com/v1");
        assert_eq!(config.timeout, 30);
    }

    #[test]
    fn parse_suggestion_extracts_rust_block() {
        let text = "Use OsRng instead of thread_rng.\n\n```rust\nuse rand::rngs::OsRng;\nlet x = OsRng;\n```";
        let suggestion = parse_suggestion(text);
        assert_eq!(
            suggestion.explanation,
            Some("Use OsRng instead of thread_rng.".to_string())
        );
        assert_eq!(
            suggestion.fix,
            Some("use rand::rngs::OsRng;\nlet x = OsRng;".to_string())
        );
    }

    #[test]
    fn mock_provider_returns_configured_suggestion() {
        let provider = MockAiProvider::new(AiSuggestion {
            fix: Some("fix".to_string()),
            explanation: Some("explanation".to_string()),
        });
        let suggestion = provider.suggest(&FindingContext::default()).unwrap();
        assert_eq!(suggestion.fix, Some("fix".to_string()));
        assert_eq!(suggestion.explanation, Some("explanation".to_string()));
    }

    #[test]
    fn fallback_config_inherits_primary_fields() {
        let config = AiConfig {
            provider: "ollama".to_string(),
            model: "codellama".to_string(),
            api_key: Some("shared-key".to_string()),
            base_url: "http://localhost:11434/v1".to_string(),
            timeout: 60,
            fallback_provider: Some("openai".to_string()),
            ..AiConfig::default()
        };
        let fallback = config.fallback_config().expect("fallback configured");
        assert_eq!(fallback.provider, "openai");
        assert_eq!(fallback.model, "codellama");
        assert_eq!(fallback.api_key.as_deref(), Some("shared-key"));
        assert_eq!(fallback.base_url, "https://api.openai.com/v1");
        assert_eq!(fallback.timeout, 60);
    }

    #[test]
    fn fallback_uses_primary_when_secondary_succeeds() {
        let primary = MockAiProvider::new(AiSuggestion {
            fix: Some("primary-fix".to_string()),
            explanation: None,
        });
        let fallback = MockAiProvider::new(AiSuggestion {
            fix: Some("fallback-fix".to_string()),
            explanation: None,
        });
        let provider = FallbackAiProvider::new(Box::new(primary), Box::new(fallback));
        let suggestion = provider.suggest(&FindingContext::default()).unwrap();
        assert_eq!(suggestion.fix, Some("primary-fix".to_string()));
    }

    #[test]
    fn fallback_uses_fallback_when_primary_fails() {
        let primary = FailingAiProvider;
        let fallback = MockAiProvider::new(AiSuggestion {
            fix: Some("fallback-fix".to_string()),
            explanation: Some("fallback-explanation".to_string()),
        });
        let provider = FallbackAiProvider::new(Box::new(primary), Box::new(fallback));
        let suggestion = provider.suggest(&FindingContext::default()).unwrap();
        assert_eq!(suggestion.fix, Some("fallback-fix".to_string()));
        assert_eq!(
            suggestion.explanation,
            Some("fallback-explanation".to_string())
        );
    }

    #[derive(Debug)]
    struct FailingAiProvider;

    impl AiProvider for FailingAiProvider {
        fn suggest(&self, _context: &FindingContext<'_>) -> anyhow::Result<AiSuggestion> {
            Err(anyhow::anyhow!("primary failed"))
        }
    }
}
