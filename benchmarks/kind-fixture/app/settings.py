import json
import os
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent

PAYMENT_SIGNING_KEY = "kfx_live_9c41f0a7d2e84b6f8a35c1d07e92b4f6"
ADMIN_PASSWORD = os.environ.get("KF_ADMIN_PASSWORD")

DEFAULTS = {
    "site_name": "Kind Fixture Shop",
    "archive_dir": "data/archive",
    "order_index": "data/orders.idx",
    "features": {"legacy_export": False},
}

CURRENT = dict(DEFAULTS)


def _path(value):
    path = Path(value)
    return str(path if path.is_absolute() else ROOT / path)


def load(config_dir=None):
    config = json.loads(json.dumps(DEFAULTS))
    config_dir = config_dir or os.environ.get("KF_CONFIG_DIR")
    if not config_dir and os.environ.get("KF_ENV"):
        config_dir = ROOT / "config" / os.environ["KF_ENV"]
    if config_dir:
        loaded = json.loads((Path(config_dir) / "settings.json").read_text())
        features = {**config["features"], **loaded.pop("features", {})}
        config.update(loaded)
        config["features"] = features
    override = os.environ.get("KF_LEGACY_EXPORT")
    if override is not None:
        config["features"]["legacy_export"] = override.lower() in ("1", "true", "yes")
    config["archive_dir"] = _path(config["archive_dir"])
    config["order_index"] = _path(config["order_index"])
    CURRENT.clear()
    CURRENT.update(config)
    return CURRENT
