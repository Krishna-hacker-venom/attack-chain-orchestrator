from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    database_url: str
    secret_key: str
    
    # Sirf naam likhein, key nahi
    groq_api_key: str = ""

    # ZAP adapter ke liye
    zap_base_url: str = "http://localhost:8090"
    zap_api_key: str = ""
    
    class Config:
        env_file = ".env"
        extra = "ignore"   # .env mein extra fields (jo Settings mein declare nahi) ignore karo

settings = Settings()