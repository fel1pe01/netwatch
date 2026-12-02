use anyhow::Result;
use std::sync::OnceLock;

/// Centralized Telegram configuration
/// Reads from environment variables (loaded from .env file)
#[derive(Debug, Clone)]
pub struct TelegramConfig {
    pub bot_token: String,
    pub chat_id: String,
    pub enabled: bool,
}

impl TelegramConfig {
    /// Create a new TelegramConfig from environment variables
    /// Returns None if required variables are not set
    pub fn from_env() -> Option<Self> {
        let bot_token = std::env::var("TELEGRAM_BOT_TOKEN").ok()?;
        let chat_id = std::env::var("TELEGRAM_CHAT_ID").ok()?;
        
        // If either is empty, consider it disabled
        if bot_token.is_empty() || chat_id.is_empty() {
            return None;
        }
        
        Some(Self {
            bot_token,
            chat_id,
            enabled: true,
        })
    }
    
    /// Create a new TelegramConfig for testing with dummy values
    #[cfg(test)]
    pub fn for_testing() -> Self {
        Self {
            bot_token: "test_bot_token".to_string(),
            chat_id: "test_chat_id".to_string(),
            enabled: true,
        }
    }
    
    /// Create a disabled config (for when Telegram is not configured)
    pub fn disabled() -> Self {
        Self {
            bot_token: String::new(),
            chat_id: String::new(),
            enabled: false,
        }
    }
    
    /// Check if the configuration is valid (has required credentials)
    pub fn is_valid(&self) -> bool {
        self.enabled && !self.bot_token.is_empty() && !self.chat_id.is_empty()
    }
    
    /// Get the Telegram API URL for sending messages
    pub fn api_url(&self) -> String {
        format!("https://api.telegram.org/bot{}/sendMessage", self.bot_token)
    }
}

/// Global Telegram configuration instance (lazy initialization)
static TELEGRAM_CONFIG: OnceLock<TelegramConfig> = OnceLock::new();

/// Initialize the global Telegram configuration
/// Should be called once at application startup
pub fn init_telegram_config() -> Result<TelegramConfig> {
    let config = TelegramConfig::from_env().unwrap_or_else(TelegramConfig::disabled);
    TELEGRAM_CONFIG.set(config.clone()).ok();
    Ok(config)
}

/// Get the global Telegram configuration
/// Returns the initialized config or a disabled one if not initialized
pub fn get_telegram_config() -> &'static TelegramConfig {
    TELEGRAM_CONFIG.get_or_init(TelegramConfig::disabled)
}

/// Check if Telegram notifications are configured and enabled
pub fn is_telegram_enabled() -> bool {
    get_telegram_config().is_valid()
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_telegram_config_from_env() {
        // Test with env vars set
        std::env::set_var("TELEGRAM_BOT_TOKEN", "test_token");
        std::env::set_var("TELEGRAM_CHAT_ID", "test_chat_id");
        
        let config = TelegramConfig::from_env().expect("Should create config from env");
        assert_eq!(config.bot_token, "test_token");
        assert_eq!(config.chat_id, "test_chat_id");
        assert!(config.enabled);
        assert!(config.is_valid());
        
        std::env::remove_var("TELEGRAM_BOT_TOKEN");
        std::env::remove_var("TELEGRAM_CHAT_ID");
    }
    
    #[test]
    fn test_telegram_config_missing_env() {
        std::env::remove_var("TELEGRAM_BOT_TOKEN");
        std::env::remove_var("TELEGRAM_CHAT_ID");
        
        let config = TelegramConfig::from_env();
        assert!(config.is_none());
    }
    
    #[test]
    fn test_telegram_config_empty_env() {
        std::env::set_var("TELEGRAM_BOT_TOKEN", "");
        std::env::set_var("TELEGRAM_CHAT_ID", "test_chat_id");
        
        let config = TelegramConfig::from_env();
        assert!(config.is_none());
        
        std::env::remove_var("TELEGRAM_BOT_TOKEN");
        std::env::remove_var("TELEGRAM_CHAT_ID");
    }
    
    #[test]
    fn test_telegram_config_disabled() {
        let config = TelegramConfig::disabled();
        assert!(!config.enabled);
        assert!(!config.is_valid());
    }
    
    #[test]
    fn test_telegram_config_for_testing() {
        let config = TelegramConfig::for_testing();
        assert!(config.enabled);
        assert!(config.is_valid());
        assert_eq!(config.bot_token, "test_bot_token");
        assert_eq!(config.chat_id, "test_chat_id");
    }
    
    #[test]
    fn test_telegram_api_url() {
        let config = TelegramConfig::for_testing();
        let url = config.api_url();
        assert_eq!(url, "https://api.telegram.org/bottest_bot_token/sendMessage");
    }
}