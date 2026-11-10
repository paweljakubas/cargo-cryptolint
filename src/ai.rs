use std::collections::HashMap;

use serde::Deserialize;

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
    match config.provider.as_str() {
        "ollama" | "openai" => Ok(Box::new(HttpAiProvider::new(config.clone()))),
        other => Err(anyhow::anyhow!("unknown AI provider: {other}")),
    }
}

/// Placeholder HTTP provider. The actual request/response logic is implemented in Step 2.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct HttpAiProvider {
    config: AiConfig,
}

impl HttpAiProvider {
    pub fn new(config: AiConfig) -> Self {
        Self { config }
    }
}

impl AiProvider for HttpAiProvider {
    fn suggest(&self, _context: &FindingContext<'_>) -> anyhow::Result<AiSuggestion> {
        // Step 2 will fill this in.
        Ok(AiSuggestion::default())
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
}
