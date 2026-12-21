"""Settings come from environment variables so the same image runs anywhere."""
from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("HOLDSHORT_CLOUD_DATA", "./holdshort-cloud-data")))
    public_url: str = field(default_factory=lambda: os.environ.get("HOLDSHORT_PUBLIC_URL", "http://127.0.0.1:8000").rstrip("/"))
    secret: str = field(default_factory=lambda: os.environ.get("HOLDSHORT_SECRET", ""))
    stripe_secret: str = field(default_factory=lambda: os.environ.get("STRIPE_SECRET_KEY", ""))
    stripe_webhook_secret: str = field(default_factory=lambda: os.environ.get("STRIPE_WEBHOOK_SECRET", ""))
    stripe_prices: dict = field(default_factory=lambda: {
        "team": os.environ.get("STRIPE_PRICE_TEAM", ""), "business": os.environ.get("STRIPE_PRICE_BUSINESS", "")})
    allow_signup: bool = field(default_factory=lambda: os.environ.get("HOLDSHORT_ALLOW_SIGNUP", "1") != "0")
    # Early access: the Team and Business plans are free for whoever asks for them, and nothing is charged. Turn it off
    # (HOLDSHORT_EARLY_ACCESS=0) once paid plans start; organizations already on early access keep it until changed.
    early_access: bool = field(default_factory=lambda: os.environ.get("HOLDSHORT_EARLY_ACCESS", "1") != "0")
    dist_dir: Path = field(default_factory=lambda: Path(os.environ.get("HOLDSHORT_DIST", "./dist")))
    behind_cloudflare: bool = field(default_factory=lambda: os.environ.get("HOLDSHORT_BEHIND_CLOUDFLARE", "0") == "1")
    self_hosted: bool = field(default_factory=lambda: os.environ.get("HOLDSHORT_SELF_HOSTED", "0") == "1")
    # Who runs this server: shown on the Terms and Privacy pages.
    legal_name: str = field(default_factory=lambda: os.environ.get("HOLDSHORT_LEGAL_NAME", ""))
    contact_email: str = field(default_factory=lambda: os.environ.get("HOLDSHORT_CONTACT_EMAIL", ""))
    governing_law: str = field(default_factory=lambda: os.environ.get("HOLDSHORT_GOVERNING_LAW", ""))
    legal_reviewed: bool = field(default_factory=lambda: os.environ.get("HOLDSHORT_LEGAL_REVIEWED", "0") == "1")

    def __post_init__(self):
        self.data_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.data_dir, 0o700)
        except OSError:
            pass
        if not self.secret:
            p = self.data_dir / "secret.key"
            if not p.exists():
                p.write_text(secrets.token_urlsafe(48))
                os.chmod(p, 0o600)
            self.secret = p.read_text().strip()

    @property
    def https(self) -> bool:
        return self.public_url.startswith("https://")

    @property
    def billing_enabled(self) -> bool:
        return bool(self.stripe_secret and self.stripe_webhook_secret)

    def _secret_file(self, env: str, name: str, make) -> str:
        if os.environ.get(env):
            return os.environ[env]
        p = self.data_dir / name
        if not p.exists():
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(make())
        return p.read_text().strip()

    def server_kem(self) -> dict:
        """Hybrid X25519 + ML-KEM-768 key devices encrypt their reports to (end-to-end past any CDN)."""
        from holdshort import pqsig
        return json.loads(self._secret_file("HOLDSHORT_SERVER_KEM", "server_kem.json", lambda: json.dumps(pqsig.generate_kem())))

    def data_key(self) -> bytes:
        """AES-256 key that encrypts request details and activity at rest in the database."""
        import base64
        return base64.b64decode(self._secret_file("HOLDSHORT_DATA_KEY", "data.key",
                                                  lambda: base64.b64encode(secrets.token_bytes(32)).decode()))

    def server_key(self) -> dict:
        """The hybrid (Ed25519 + ML-DSA-65) key that signs policies and approval decisions."""
        from holdshort import pqsig
        env = os.environ.get("HOLDSHORT_SERVER_KEY")
        if env:
            return json.loads(env)
        p = self.data_dir / "server_key.json"
        if not p.exists():
            p.write_text(json.dumps(pqsig.generate()))
            os.chmod(p, 0o600)
        return json.loads(p.read_text())
