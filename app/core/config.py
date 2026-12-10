from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    database_url: str
    secret_key: str
    
    # Sirf naam likhein, key nahi
    groq_api_key: str = ""

    # LLM provider (OpenAI-compatible). .env mein set karo:
    #   LLM_API_KEY, LLM_BASE_URL, LLM_MODEL
    # Khaali chhodne par groq_api_key aur Groq defaults fallback ban jaate hain.
    llm_api_key: str = ""
    llm_base_url: str = "https://api.groq.com/openai/v1"
    llm_model: str = "openai/gpt-oss-20b"

    # ZAP adapter ke liye
    zap_base_url: str = "http://localhost:8090"
    zap_api_key: str = ""

    # --- Engagement profile (authorized testing scope + program rules) ---
    # ScopeGuard inhi hosts/CIDRs tak execution limit karta hai. Default: local lab.
    # Ek authorized bug-bounty program ke liye .env mein set karo, e.g.:
    #   ENGAGEMENT_SCOPE=app.aikido.dev
    #   ENGAGEMENT_RPS=5
    #   ENGAGEMENT_HEADER=X-Intigriti: your-username
    engagement_scope: str = "127.0.0.1/32,localhost"
    engagement_rps: int = 0            # 0 = no explicit cap (local lab); program ke liye e.g. 5
    engagement_header: str = ""        # "Name: value" — har outbound scan request par bheja jayega
    
    class Config:
        env_file = ".env"
        extra = "ignore"   # .env mein extra fields (jo Settings mein declare nahi) ignore karo

settings = Settings()