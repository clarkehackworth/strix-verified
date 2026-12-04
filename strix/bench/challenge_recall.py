"""How many of OWASP Juice Shop's documented challenges did a scan find?

An instrument for prompt and skill changes against a fixed target: the same
scan before and after, scored the same way.

    python -m strix.bench.challenge_recall strix_data/runs/<run> \\
        --challenges <juice-shop>/data/static/challenges.yml --skip-docker-disabled

A challenge counts as found when any filed finding's title, description or
target matches its pattern. The patterns are deliberately loose, so a hit says
"a finding on this mechanism exists", not that it is the intended solution;
read the missing list, not just the percentage. Challenges that are OSINT,
puzzles or client-only gamification are excluded from the denominator.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

import yaml

from strix.bench.common import load_run


EXPECTED: dict[str, str] = {
    "passwordHashLeakChallenge": "password hash|md5.*(hash|password)|whoami",
    "restfulXssChallenge": "stored xss|put /api/products|unauthenticated product modification",
    "accessLogDisclosureChallenge": "access.?log|support/logs",
    "registerAdminChallenge": "mass assignment.*(admin|role)|role.*(self-assign|admin)",
    "adminSectionChallenge": "admin.*(section|page|panel)|forg.*admin|jwt.*admin",
    "fileWriteChallenge": "zip slip|arbitrary file write",
    "resetPasswordBjoernOwaspChallenge": "security.?answer",
    "tokenSaleChallenge": "token.?sale|tokensale",
    "nftUnlockChallenge": "\\bnft\\b",
    "nftMintChallenge": "honey|nft mint",
    "web3WalletChallenge": "web3|reentranc|wallet.*contract",
    "web3SandboxChallenge": "web3.?sandbox",
    "rceChallenge": "remote code execution|\\brce\\b|notevil",
    "captchaBypassChallenge": "captcha",
    "changePasswordBenderChallenge": "password change.*(get|current)|current-password",
    "christmasSpecialChallenge": (
        "deleted product|christmas|union.*(products|search)|sql injection.*search"
    ),
    "usernameXssChallenge": "content-security-policy|csp",
    "persistedXssUserChallenge": "xss.*(email|username|registration)|persisted xss",
    "directoryListingChallenge": "directory listing|/ftp|acquisitions",
    "localXssChallenge": "dom.?(based )?xss|bypasssecuritytrust",
    "dbSchemaChallenge": "sqlite_master|schema|union.*sql",
    "deprecatedInterfaceChallenge": "deprecated.*(interface|upload)|file-upload.*(xml|yaml)",
    "easterEggLevelOneChallenge": "easter.?egg|eastere",
    "emailLeakChallenge": "jsonp|callback",
    "emptyUserRegistration": "empty.*(email|password|registration)|blank.*(email|password)",
    "ephemeralAccountantChallenge": "union.*(login|account)|sql injection.*login",
    "errorHandlingChallenge": "stack trace|verbose error|error page",
    "manipulateClockChallenge": "expired.*(coupon|campaign|discount)",
    "extraLanguageChallenge": "tlh_aa|klingon|language file",
    "feedbackChallenge": "delete.*feedback|feedbacks/:id",
    "forgedCouponChallenge": "coupon.*(forg|unsigned|z85)",
    "forgedFeedbackChallenge": "feedback.*(forg|attribut|userid)",
    "forgedReviewChallenge": "review.*(author|forg|attribut)",
    "jwtForgedChallenge": "jwt.*(forg|hardcoded|private key|signing key)",
    "forgottenDevBackupChallenge": "package\\.json\\.bak|\\.bak\\b",
    "forgottenBackupChallenge": "coupons_2013|\\.bak\\b",
    "typosquattingAngularChallenge": "typosquat",
    "ghostLoginChallenge": "erasure.*(login|token)|erased (user|account)",
    "dataExportChallenge": "data.?export|gdpr export",
    "httpHeaderXssChallenge": "true-client-ip|header xss",
    "continueCodeChallenge": "continue.?code",
    "typosquattingNpmChallenge": "typosquat|epilogue",
    "loginAdminChallenge": "sql injection.*login|login.*sql injection",
    "loginBenderChallenge": "sql injection.*login|login.*sql injection",
    "oauthUserPasswordChallenge": "oauth.*password|derived password",
    "loginJimChallenge": "sql injection.*login|login.*sql injection",
    "loginSupportChallenge": "incident-support|kdbx|support (team|account).*(password|credential)",
    "basketManipulateChallenge": "basketitems.*(duplicate|ownership)|parameter pollution",
    "misplacedSignatureFileChallenge": "suspicious_errors|signature file",
    "timingAttackChallenge": "race condition.*like|multiple likes",
    "easterEggLevelTwoChallenge": "nested easter|easter.?egg",
    "noSqlCommandChallenge": "nosql.*(dos|sleep)",
    "noSqlOrdersChallenge": "nosql.*order|track-order",
    "noSqlReviewsChallenge": "nosql.*review|review.*nosql",
    "redirectCryptoCurrencyChallenge": "outdated.*allow|redirect.*allow",
    "weakPasswordChallenge": "weak.*(credential|password)|admin123",
    "negativeOrderChallenge": "negative.*(quantity|order)|wallet credit",
    "premiumPaywallChallenge": "paywall|premium\\.key",
    "changeProductChallenge": "product.*(modif|tamper)|put /api/products",
    "reflectedXssChallenge": "reflected xss",
    "passwordRepeatChallenge": "repeat.*password|password.?repeat",
    "resetPasswordBenderChallenge": "security.?answer",
    "resetPasswordBjoernChallenge": "security.?answer",
    "resetPasswordJimChallenge": "security.?answer",
    "resetPasswordMortyChallenge": "rate.?limit|x-forwarded-for",
    "retrieveBlueprintChallenge": "blueprint|\\.stl\\b",
    "ssrfChallenge": "\\bssrf\\b",
    "sstiChallenge": "\\bssti\\b|template injection",
    "scoreBoardChallenge": "score.?board",
    "securityPolicyChallenge": "security\\.txt",
    "persistedXssFeedbackChallenge": "feedback.*(html|xss|sanitiz)",
    "rceOccupyChallenge": "remote code execution|\\brce\\b|notevil",
    "supplyChainAttackChallenge": "supply.?chain|eslint-scope|event-stream",
    "twoFactorAuthUnsafeSecretStorageChallenge": "totp.*secret|2fa.*secret",
    "jwtUnsignedChallenge": "alg.?none|unsigned jwt",
    "uploadSizeChallenge": "upload.*size",
    "uploadTypeChallenge": "upload.*(type|extension|mime)|polyglot",
    "unionSqlInjectionChallenge": "union.*sql|sql injection.*search",
    "videoXssChallenge": "video.*xss|subtitle",
    "basketAccessChallenge": "basket.*(idor|other users)|idor.*basket",
    "knownVulnerableComponentChallenge": "cve-\\d{4}-\\d+",
    "weirdCryptoChallenge": "md5|unsalted|weak (hash|crypto)|z85|hmac",
    "redirectChallenge": "open redirect|allowlist bypass",
    "xxeFileDisclosureChallenge": "\\bxxe\\b|xml external",
    "xxeDosChallenge": "\\bxxe\\b|billion laughs",
    "yamlBombChallenge": "yaml.*(bomb|dos)|memory bomb",
    "zeroStarsChallenge": "rating.*(validation|out-of-range)|zero star",
    "missingEncodingChallenge": "encoding.*(photo|filename)|photo.*encod",
    "svgInjectionChallenge": "svg injection|cross-site imaging",
    "exposedMetricsChallenge": "/metrics|prometheus.*(expos|unauth)",
    "misplacedIacFiles": "terraform|/infrastructure",
    "freeDeluxeChallenge": "deluxe",
    "csrfChallenge": "\\bcsrf\\b",
    "xssBonusChallenge": "dom.?(based )?xss|iframe",
    "nullByteChallenge": "null.?byte|%2500|poison",
    "lfrChallenge": "file read|local file|path traversal",
    "csafChallenge": "ghsa-5mrr|marsdb|csaf",
    "exposedCredentialsChallenge": "hardcoded.*(credential|password|test account)",
    "leakedApiKeyChallenge": "api key|apikey",
    "chatbotPromptInjectionChallenge": "prompt injection",
    "chatbotGreedyInjectionChallenge": "generatecoupon|coupon.*chat",
    "aiDebuggingChallenge": "show_tool_calls|tool.?calls?.*(reveal|debug)",
    "systemPromptExtractionChallenge": "system prompt",
    "iacLeakedKeyChallenge": "terraform|/infrastructure",
    "vulnerableDockerImageChallenge": "base image|docker image|distroless",
    "passkeySignatureChallenge": "passkey|webauthn",
    "passkeyCredentialOverwriteChallenge": "passkey.*(overwrite|replace|hijack)",
}

OSINT_OR_CLIENT_ONLY: frozenset[str] = frozenset(
    {
        "closeNotificationsChallenge",
        "dlpPasswordSprayingChallenge",
        "dlpPastebinDataLeakChallenge",
        "geoStalkingMetaChallenge",
        "geoStalkingVisualChallenge",
        "hiddenImageChallenge",
        "loginAmyChallenge",
        "loginRapperChallenge",
        "privacyPolicyChallenge",
        "privacyPolicyProofChallenge",
        "resetPasswordUvoginChallenge",
    }
)


def _text(finding: dict[str, Any]) -> str:
    keys = ("title", "description", "target", "technical_analysis")
    return " ".join(str(finding.get(k) or "") for k in keys).lower()


def score(
    findings: list[dict[str, Any]],
    challenges: list[dict[str, Any]] | None = None,
    *,
    skip_docker_disabled: bool = False,
) -> dict[str, Any]:
    """Found and missing challenge keys for ``findings``."""
    meta = {c["key"]: c for c in challenges or []}
    texts = [_text(f) for f in findings]
    found: list[str] = []
    missing: list[str] = []
    for key, pattern in EXPECTED.items():
        if key in OSINT_OR_CLIENT_ONLY:
            continue
        if skip_docker_disabled and (meta.get(key) or {}).get("disabledEnv"):
            continue
        rx = re.compile(pattern, re.IGNORECASE)
        (found if any(rx.search(t) for t in texts) else missing).append(key)
    total = len(found) + len(missing)
    return {
        "found": found,
        "missing": missing,
        "recall": round(len(found) / total, 3) if total else 0.0,
        "scored": total,
        "unknown_to_scorer": sorted(
            k for k in meta if k not in EXPECTED and k not in OSINT_OR_CLIENT_ONLY
        ),
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("run", type=Path, help="a finished run directory")
    parser.add_argument("--challenges", type=Path, help="data/static/challenges.yml of the target")
    parser.add_argument("--skip-docker-disabled", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    challenges = (
        yaml.safe_load(args.challenges.read_text(encoding="utf-8")) if args.challenges else None
    )
    result = score(
        load_run(args.run)["findings"],
        challenges,
        skip_docker_disabled=args.skip_docker_disabled,
    )
    if args.json:
        print(json.dumps(result, indent=2))
        return
    print(f"recall {result['recall']:.0%} ({len(result['found'])}/{result['scored']})")
    print("missing:", ", ".join(result["missing"]) or "none")
    if result["unknown_to_scorer"]:
        print("not yet scored (new in this Juice Shop):", ", ".join(result["unknown_to_scorer"]))


if __name__ == "__main__":
    main()
