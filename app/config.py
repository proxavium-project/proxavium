"""Central settings – everything is controlled through environment variables."""
from __future__ import annotations

import os
import pwd
import shutil
from dataclasses import dataclass, field
from pathlib import Path


def env(name: str, default: str = "") -> str:
    """Read an environment variable; empty values count as unset."""
    return os.environ.get(name) or default


_env = env


@dataclass(frozen=True)
class Settings:
    database_url: str = field(default_factory=lambda: _env(
        "PROXAVIUM_DATABASE_URL", "postgresql+psycopg://proxavium:proxavium@localhost:5432/proxavium"))
    data_dir: Path = field(default_factory=lambda: Path(_env("PROXAVIUM_DATA_DIR", "/data")))
    nginx_bin: str = field(default_factory=lambda: _env("PROXAVIUM_NGINX_BIN", shutil.which("nginx") or "/usr/sbin/nginx"))
    certbot_bin: str = field(default_factory=lambda: _env("PROXAVIUM_CERTBOT_BIN", shutil.which("certbot") or "certbot"))
    # Ports nginx occupies for HTTP/HTTPS (collision check for streams)
    http_port: int = field(default_factory=lambda: int(_env("PROXAVIUM_HTTP_PORT", "80")))
    https_port: int = field(default_factory=lambda: int(_env("PROXAVIUM_HTTPS_PORT", "443")))
    admin_port: int = field(default_factory=lambda: int(_env("PROXAVIUM_ADMIN_PORT", "81")))
    secure_cookies: bool = field(default_factory=lambda: _env("PROXAVIUM_SECURE_COOKIES", "false").lower() == "true")
    session_hours: int = field(default_factory=lambda: int(_env("PROXAVIUM_SESSION_HOURS", "12")))
    manage_nginx: bool = field(default_factory=lambda: _env("PROXAVIUM_MANAGE_NGINX", "true").lower() == "true")
    health_enabled: bool = field(default_factory=lambda: _env("PROXAVIUM_HEALTHCHECKS", "true").lower() == "true")
    initial_admin_user: str = field(default_factory=lambda: _env("PROXAVIUM_ADMIN_USER", ""))
    initial_admin_password: str = field(default_factory=lambda: _env("PROXAVIUM_ADMIN_PASSWORD", ""))

    # --- derived paths -------------------------------------------------------
    @property
    def nginx_dir(self) -> Path:
        return self.data_dir / "nginx"

    @property
    def live_dir(self) -> Path:
        return self.nginx_dir / "live"

    @property
    def staging_dir(self) -> Path:
        return self.nginx_dir / "staging"

    @property
    def backup_dir(self) -> Path:
        return self.nginx_dir / "backup"

    @property
    def pid_file(self) -> Path:
        return self.nginx_dir / "nginx.pid"

    @property
    def log_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def acme_webroot(self) -> Path:
        return self.data_dir / "acme-webroot"

    @property
    def letsencrypt_dir(self) -> Path:
        return self.data_dir / "letsencrypt"

    @property
    def custom_cert_dir(self) -> Path:
        return self.data_dir / "certs"

    @property
    def worker_user(self) -> str:
        override = env("PROXAVIUM_NGINX_USER")
        if override:
            return override
        for candidate in ("nginx", "www-data"):
            try:
                pwd.getpwnam(candidate)
                return candidate
            except KeyError:
                continue
        return "nobody"

    def ensure_dirs(self) -> None:
        for d in (self.nginx_dir, self.live_dir, self.log_dir, self.acme_webroot,
                  self.letsencrypt_dir, self.custom_cert_dir):
            d.mkdir(parents=True, exist_ok=True)
        # nginx workers (not root) must reach the challenge and htpasswd files. With bind mounts the
        # host folder may be 700 – then only allow traversal (o+x), not listing. Permissions of
        # subfolders such as letsencrypt/ are left untouched.
        for d in (self.data_dir, self.nginx_dir):
            mode = d.stat().st_mode & 0o7777
            if mode & 0o001 == 0:
                os.chmod(d, mode | 0o001)
        os.chmod(self.acme_webroot, 0o755)


settings = Settings()
