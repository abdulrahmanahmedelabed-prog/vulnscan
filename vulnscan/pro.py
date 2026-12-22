"""Kashif Pro: finding and loading the separately installed ``kashif_pro`` package.

Kashif itself stays complete, free and open source (AGPL-3.0). Pro features live in the ``kashif_pro``
package, which is sent to license holders with their license file. This module is the only place that decides whether a Pro feature can
run: a valid license (active or in its grace period, see :mod:`vulnscan.license`) and an installed
``kashif_pro`` whose ``API_VERSION`` this Kashif supports. Nothing here touches the network.
"""

from __future__ import annotations

import importlib

from . import license as _license

PACKAGE = "kashif_pro"
API_VERSIONS = (1,)            # the kashif_pro.API_VERSION values this Kashif can drive
PRICING_URL = "https://abdulrahmanahmedelabed-prog.github.io/vulnscan/#pricing"


class ProUnavailable(Exception):
    """A Pro feature cannot run. ``reason`` is ``no-license``, ``expired``, ``bad-license``, ``not-installed`` or
    ``incompatible``; ``en`` and ``ar`` are the messages for the user."""

    def __init__(self, reason: str, en: str, ar: str):
        super().__init__(en)
        self.reason, self.en, self.ar = reason, en, ar

    def message(self, lang: str = "en") -> str:
        return self.ar if lang == "ar" else self.en


def _require_license() -> "_license.License":
    path = _license.license_path()
    lic = None
    if path.exists():
        try:
            lic = _license.parse(_license._read(path))
        except _license.LicenseError as e:
            raise ProUnavailable("bad-license", f"the installed license is not valid: {str(e)}",
                                 f"الترخيص المثبّت غير صالح: {e.ar}") from None
        except OSError as e:
            raise ProUnavailable("bad-license", f"cannot read the installed license: {e}",
                                 f"تعذّرت قراءة الترخيص المثبّت: {e}") from None
    if lic is None:
        raise ProUnavailable(
            "no-license",
            f"this is a Kashif Pro feature and needs a Pro or Team license ({PRICING_URL}); "
            "install it with: kashif license install FILE",
            f"هذه ميزة من Kashif Pro وتحتاج ترخيص Pro أو Team ({PRICING_URL})؛ "
            "ثبّته بالأمر: kashif license install FILE")
    if not lic.valid():
        raise ProUnavailable("expired", f"the license expired on {lic.expires}; renew it to use Kashif Pro",
                             f"انتهى الترخيص في {lic.expires}؛ جدّده لاستخدام Kashif Pro")
    return lic


def load():
    """``(kashif_pro module, License)`` when a Pro feature can run; raises :class:`ProUnavailable` otherwise."""
    lic = _require_license()
    try:
        module = importlib.import_module(PACKAGE)
    except ImportError:
        raise ProUnavailable(
            "not-installed",
            "your license is valid, but the Kashif Pro package is not installed: "
            "pip install the kashif_pro file sent with your license",
            "ترخيصك صالح، لكن حزمة Kashif Pro غير مثبّتة: ثبّت ملف kashif_pro المرسل مع ترخيصك بالأمر pip install") from None
    api = getattr(module, "API_VERSION", None)
    if api not in API_VERSIONS:
        version = getattr(module, "__version__", "?")
        raise ProUnavailable(
            "incompatible", f"Kashif Pro {version} does not match this Kashif; update both to the latest version",
            f"إصدار Kashif Pro {version} لا يتوافق مع هذا الإصدار من Kashif؛ حدّث الاثنين إلى آخر إصدار")
    return module, lic


def installed_version() -> str | None:
    """The version of the installed ``kashif_pro`` package, or None (for ``kashif license status``)."""
    try:
        return str(getattr(importlib.import_module(PACKAGE), "__version__", "?"))
    except ImportError:
        return None
