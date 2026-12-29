"""Read-only stack detection for the audit tracker: which control set fits the project, and which controls apply.

Reads manifests and a bounded number of source files; never runs project code and never uses the network.
  detect(project) -> {"profile": "mobile" | "web", "summary": "Flutter · Android + iOS · Firebase", ...}
  applicability(control_set, stack) -> {control_id: (applies, hint_or_reason)}
"""

from __future__ import annotations

import json
import re
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".dart_tool", "build", "Pods", ".gradle", ".idea", ".vscode", "dist",
             ".next", ".symlinks", ".security-skill", "vendor", "__pycache__", ".venv", "venv", ".fvm"}
MAX_FILES = 4000
MAX_SOURCE_READS = 1500
MAX_BYTES = 512 * 1024

IAP_PACKAGES = ("in_app_purchase", "purchases_flutter", "flutter_inapp_purchase", "flutter_stripe", "pay",
                "react-native-iap", "react-native-purchases", "@stripe/stripe-react-native", "expo-in-app-purchases")
IAP_NATIVE = re.compile(r"com\.android\.billingclient|import\s+StoreKit|SKPaymentQueue|Product\.purchase\(")
DEEP_LINK_PACKAGES = ("app_links", "uni_links", "firebase_dynamic_links", "branch_sdk", "flutter_branch_sdk",
                      "react-native-branch", "expo-linking")
WEBVIEW_PACKAGES = ("webview_flutter", "flutter_inappwebview", "flutter_webview_plugin", "react-native-webview")
WEBVIEW_NATIVE = re.compile(r"\bWKWebView\b|\bandroid\.webkit\.WebView\b|<WebView\b")
CHANNEL_RE = re.compile(r"\b(MethodChannel|EventChannel|BasicMessageChannel|FlutterMethodChannel|FlutterEventChannel)\b")
SOURCE_EXT = {".dart", ".kt", ".java", ".swift", ".m", ".mm", ".js", ".jsx", ".ts", ".tsx"}


def _read(p: Path) -> str:
    try:
        if p.stat().st_size > MAX_BYTES:
            return ""
        return p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _walk(root: Path):
    count = 0
    stack = [root]
    while stack and count < MAX_FILES:
        d = stack.pop()
        try:
            entries = sorted(d.iterdir())
        except OSError:
            continue
        for p in entries:
            if p.is_symlink():
                continue
            if p.is_dir():
                if p.name not in SKIP_DIRS:
                    stack.append(p)
            else:
                count += 1
                yield p
                if count >= MAX_FILES:
                    return


def _deps(pubspec: str, package_json: str) -> set[str]:
    names = set(re.findall(r"^\s{2,4}([a-z0-9_]+)\s*:", pubspec, re.M))
    try:
        pkg = json.loads(package_json) if package_json else {}
        for key in ("dependencies", "devDependencies"):
            names |= set((pkg.get(key) or {}).keys())
    except ValueError:
        pass
    return names


def detect(project: Path) -> dict:
    root = Path(project).resolve()
    files = list(_walk(root))
    names = {p.name for p in files}
    pubspec = _read(root / "pubspec.yaml")
    package_json = _read(root / "package.json")
    deps = _deps(pubspec, package_json)

    flutter = bool(re.search(r"^\s*flutter\s*:", pubspec, re.M))
    react_native = bool({"react-native", "expo"} & deps)
    manifests = [p for p in files if p.name == "AndroidManifest.xml"]
    plists = [p for p in files if p.name == "Info.plist" and "ios" in p.relative_to(root).parts[:2]] or \
        [p for p in files if p.name == "Info.plist"]
    android = bool(manifests) or (root / "android").is_dir()
    ios = bool(plists) or (root / "ios").is_dir() or any(p.suffix == ".xcodeproj" for p in files)
    manifest_text = "\n".join(_read(p) for p in manifests[:20])
    plist_text = "\n".join(_read(p) for p in plists[:10])
    entitlements = "\n".join(_read(p) for p in files if p.suffix == ".entitlements")

    firebase = bool((root / "firebase.json").exists() or "google-services.json" in names
                    or "GoogleService-Info.plist" in names or any(d.startswith("firebase_") for d in deps)
                    or "firebase" in deps)
    supabase = bool((root / "supabase").is_dir() or {"supabase_flutter", "supabase", "@supabase/supabase-js"} & deps)

    sources = [p for p in files if p.suffix in SOURCE_EXT][:MAX_SOURCE_READS]
    channels = webview_native = iap_native = False
    for p in sources:
        text = _read(p)
        channels = channels or bool(CHANNEL_RE.search(text))
        webview_native = webview_native or bool(WEBVIEW_NATIVE.search(text))
        iap_native = iap_native or bool(IAP_NATIVE.search(text))
        if channels and webview_native and iap_native:
            break

    deep_links = bool(set(DEEP_LINK_PACKAGES) & deps
                      or re.search(r"<data\s[^>]*android:(scheme|host)", manifest_text)
                      or "CFBundleURLTypes" in plist_text or "associated-domains" in entitlements)
    features = {
        "flutter": flutter, "react_native": react_native, "android": android, "ios": ios,
        "firebase": firebase, "supabase": supabase,
        "webview": bool(set(WEBVIEW_PACKAGES) & deps) or webview_native,
        "platform_channels": channels,
        "deep_links": deep_links,
        "iap": bool(set(IAP_PACKAGES) & deps) or iap_native,
    }
    profile = "mobile" if (android or ios) and (flutter or react_native or manifests or plists) else "web"

    parts = []
    if flutter:
        parts.append("Flutter")
    elif react_native:
        parts.append("React Native")
    if android or ios:
        parts.append(" + ".join(x for x, on in (("Android", android), ("iOS", ios)) if on))
    backend = " + ".join(x for x, on in (("Firebase", firebase), ("Supabase", supabase)) if on)
    if backend:
        parts.append(backend)
    extras = [x for x, k in (("WebView", "webview"), ("platform channels", "platform_channels"),
                             ("deep links", "deep_links"), ("in-app purchases", "iap")) if features[k]]
    if extras:
        parts.append(", ".join(extras))
    return {"profile": profile, "features": features, "summary": " · ".join(parts)}


def applicability(control_set: str, stack: dict | None) -> dict[str, tuple[bool, str]]:
    """Per control: (applies, text). When it applies, text is a hint for the board; otherwise the N/A reason."""
    if control_set != "mobile" or not stack:
        return {}
    f = stack.get("features", {})
    backend = " and ".join(x for x, k in (("Firebase rules", "firebase"), ("Supabase RLS", "supabase")) if f.get(k))
    out: dict[str, tuple[bool, str]] = {
        "android_manifest": (True, "") if f.get("android") else (False, "No Android target in this project"),
        "ios_ats": (True, "") if f.get("ios") else (False, "No iOS target in this project"),
        "backend_rules": (True, backend) if backend else (False, "No Firebase or Supabase backend found"),
        "app_check": ((True, "App Check") if f.get("firebase") else
                      (True, "API abuse: rate limits, function auth") if f.get("supabase") else
                      (False, "No Firebase or Supabase backend found")),
        "platform_channels": ((True, "") if f.get("platform_channels") else
                              (False, "No MethodChannel / EventChannel code found") if f.get("flutter") else
                              (False, "Not a Flutter app")),
        "deep_links": (True, "") if f.get("deep_links") else (False, "No deep links or URL schemes configured"),
        "purchase_validation": (True, "") if f.get("iap") else (False, "No in-app purchase or payment SDK found"),
        "input_webview": (True, "includes WebView" if f.get("webview") else "no WebView found"),
        "obfuscation": (True, "flutter build --obfuscate" if f.get("flutter") else "R8 / ProGuard"),
    }
    return out
