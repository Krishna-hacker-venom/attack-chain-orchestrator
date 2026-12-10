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
    
    class Config:
        env_file = ".env"
        extra = "ignore"   # .env mein extra fields (jo Settings mein declare nahi) ignore karo

settings = Settings()