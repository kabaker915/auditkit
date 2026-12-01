"""Django 配置样例：硬编码密钥与调试开关。"""

SECRET_KEY = "django-insecure-9x2!kLm#Qw8^vRtY4uPz7sNc3bGf6hJd"
DEBUG = True
ALLOWED_HOSTS = ["*"]

DATABASE_URL = "postgresql://portal_app:Pg2024Pass@10.0.0.12:5432/portal"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.mysql",
        "NAME": "portal",
        "USER": "root",
        "PASSWORD": "Root@123456",
        "HOST": "10.0.0.12",
    }
}

CORS_ALLOW_ALL_ORIGINS = True
CORS_ORIGIN_ALLOW_ALL = True
