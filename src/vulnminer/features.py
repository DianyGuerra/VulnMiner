"""Fase 3 SEMMA (Modify): Extracción de características estáticas, TF-IDF de código y pipeline reproducible."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Iterable

import numpy as np
from scipy import sparse

CODE_TOKEN_RE = re.compile(
    r"@[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*|==|!=|<=|>=|\.\.\.|\*"
)

LANGUAGES = ["python", "java", "javascript", "typescript", "config"]

STATIC_FEATURE_NAMES = [
    "code_length_log",
    "line_count",
    "has_dynamic_sql",
    "has_param_sql",
    "has_os_exec",
    "has_rest_endpoint",
    "has_id_param",
    "has_auth_check",
    "has_mass_assign_pattern",
    "has_dto_validation",
    "has_http_client_call",
    "has_url_allowlist",
    "has_weak_crypto",
    "has_strong_crypto",
    "has_hardcoded_secret",
    "has_env_secret",
    "has_insecure_jwt",
    "has_secure_jwt",
    "has_permissive_cors_or_debug",
    "has_privileged_container",
    "has_unbounded_resource",
    "has_rate_or_bound_limit",
    "has_supply_chain_risk",
    "has_bad_exception_handling",
]


def extract_static_features_single(code: str) -> list[float]:
    """Extrae 24 características numéricas estáticas y sintácticas de un fragmento de código o configuración."""
    c = code or ""
    cl = c.lower()
    lines = c.splitlines()

    has_dynamic_sql = float(
        bool(
            re.search(r"(select|insert|update|delete)\s+.{0,80}(from|into|set)", cl)
            and (
                re.search(r'f["\'].*\{.*\}', c)
                or re.search(r"\+\s*[a-zA-Z_]", c)
                or "${" in c
            )
            and not re.search(r"preparestatement|%\s*s|\$1|\?", cl)
        )
    )
    has_param_sql = float(
        bool(re.search(r"preparestatement|%s|\$1|\?\s*[,\)]", cl))
    )
    has_os_exec = float(
        bool(
            re.search(
                r"subprocess\.popen|shell\s*=\s*true|execsync|runtime\.getruntime\(\)\.exec|os\.system|\bexec\(",
                cl,
            )
        )
    )
    has_rest_endpoint = float(
        bool(
            re.search(
                r"@app\.|@router\.|@get\(|@post\(|@put\(|@patch\(|@delete\(|@(get|post|put|delete|patch)mapping|app\.(get|post|put|delete|patch)\(|router\.(get|post|put|delete|patch)\(",
                cl,
            )
        )
    )
    has_id_param = float(
        bool(
            re.search(
                r":id\b|\{id\}|_id\b|req\.params\.|@param\(|@pathvariable|findbyid|find_by_id|findbypk|objects\.get",
                cl,
            )
        )
    )
    has_auth_check = float(
        bool(
            re.search(
                r"useguards|preauthorize|get_current_user|requireauth|owner_id|findoneforowner|findbyidandowner|principal\.getname|userid:\s*req\.user\.id",
                cl,
            )
        )
    )
    has_mass_assign = float(
        bool(
            re.search(
                r"\.\.\.body|\.\.\.req\.body|setattr\(|update\(\*\*|object\.assign\(|copyproperties|findbyidandupdate\([^,]+,\s*req\.body|@requestbody\s+\w+\s+(entity|rawmodel)",
                cl,
            )
        )
    )
    has_dto_validation = float(
        bool(
            re.search(
                r"validationpipe|whitelist:\s*true|forbidnonwhitelisted|@valid\b|zod|pydantic",
                cl,
            )
        )
    )
    has_http_client = float(
        bool(
            re.search(
                r"requests\.(get|post)|urllib\.request\.urlopen|axios\.(get|post)|fetch\(|resttemplate|new\s+url\(",
                cl,
            )
        )
    )
    has_url_allowlist = float(
        bool(re.search(r"allowed_hosts|urlparse|hostname\s+not\s+in|allowlist", cl))
    )
    has_weak_crypto = float(
        bool(
            re.search(
                r"hashlib\.(md5|sha1)|createhash\([\"'](md5|sha1)|getinstance\([\"'](md5|sha-?1)|mode_ecb|des-ecb|aes/ecb|node_tls_reject_unauthorized",
                cl,
            )
        )
    )
    has_strong_crypto = float(
        bool(
            re.search(
                r"bcrypt|argon2|bcryptpasswordencoder|aes-gcm|pbkdf2", cl
            )
        )
    )
    has_env_secret = float(
        bool(re.search(r"os\.environ|process\.env\.\w+|\$\{[A-Z_]+\}", c))
    )
    has_hardcoded_secret = float(
        bool(
            re.search(
                r'(secret|password|api_key|jwt_secret|signing_key)\s*[:=]\s*["\']?[^"\'\s\$\{]{6,}',
                cl,
            )
            and not has_env_secret
            and not re.search(r"bcrypt|hash_password|raw_password|hashpwd", cl)
        )
    )
    has_insecure_jwt = float(
        bool(
            re.search(
                r'verify_signature["\']\s*:\s*false|algorithm\s*=\s*["\']none|algorithms:\s*\[[^\]]*["\']none|parseclaimsjwt|jwt\.decode\(\s*token\s*\)',
                cl,
            )
        )
    )
    has_secure_jwt = float(
        bool(
            re.search(
                r'algorithms\s*[:=]\s*\[\s*["\']hs256["\']\s*\]|verify_exp["\']\s*:\s*true',
                cl,
            )
        )
    )
    has_permissive_cors_debug = float(
        bool(
            re.search(
                r'allow_origins\s*=\s*\[\s*["\']\*["\']\s*\]|origins?\s*[:=]\s*["\']\*["\']|debug\s*[:=]\s*true|flask_debug\s*=\s*1|include:\s*["\']\*["\']|include-stacktrace\s*[:=]\s*always|h2\.console\.enabled\s*=\s*true|permitall\(\)|show-details:\s*always',
                cl,
            )
        )
    )
    has_privileged_container = float(
        bool(re.search(r"user\s+root|privileged:\s*true|image:\s*\S+:latest|from\s+\S+:latest", cl))
    )
    has_unbounded_resource = float(
        bool(
            re.search(
                r"limit:\s*int\s*=\s*1000|999999|500mb|take:\s*limit|pagerequest\.of\(0,\s*size\)|range\(size\)",
                cl,
            )
        )
    )
    has_rate_or_bound = float(
        bool(re.search(r"math\.min|le\s*=\s*100|@max\(|ratelimit|helmet\(\)|limit:\s*[\"']1mb", cl))
    )
    has_supply_chain = float(
        bool(
            re.search(
                r'pyyaml>=|django==2\.|cryptography==2\.|"\*"|"\^0\.19|"latest"|log4j-core|2\.14\.1|2\.9\.8|unsafeloader|curl\s+-ssl|require\(req\.body|import\(pkg\)',
                cl,
            )
        )
    )
    has_bad_exception = float(
        bool(
            re.search(
                r"traceback\.format_exc|err\.stack|printstacktrace|ex\.tostring\(\)|except\s+exception:\s*\n\s*pass|catch\s*\([^)]*\)\s*\{\s*(//[^\n]*)?\s*\}",
                cl,
            )
        )
    )

    return [
        math.log1p(len(c)),
        float(len(lines)),
        has_dynamic_sql,
        has_param_sql,
        has_os_exec,
        has_rest_endpoint,
        has_id_param,
        has_auth_check,
        has_mass_assign,
        has_dto_validation,
        has_http_client,
        has_url_allowlist,
        has_weak_crypto,
        has_strong_crypto,
        has_hardcoded_secret,
        has_env_secret,
        has_insecure_jwt,
        has_secure_jwt,
        has_permissive_cors_debug,
        has_privileged_container,
        has_unbounded_resource,
        has_rate_or_bound,
        has_supply_chain,
        has_bad_exception,
    ]


def tokenize_code(text: str) -> list[str]:
    """Tokenizador léxico para código fuente y configuraciones (unigramas y bigramas)."""
    raw_tokens = [t.lower() for t in CODE_TOKEN_RE.findall(text or "")]
    tokens = list(raw_tokens)
    for i in range(len(raw_tokens) - 1):
        tokens.append(f"{raw_tokens[i]}__{raw_tokens[i + 1]}")
    return tokens


class TfidfCodeVectorizer:
    """Vectorizador TF-IDF disperso especializado en tokens de código fuente."""

    def __init__(self, max_features: int = 1800, min_df: int = 2) -> None:
        self.max_features = max_features
        self.min_df = min_df
        self.vocab_: dict[str, int] = {}
        self.idf_: np.ndarray = np.array([])

    def fit(self, texts: Iterable[str]) -> "TfidfCodeVectorizer":
        docs = [tokenize_code(t) for t in texts]
        n_docs = len(docs)
        df_counter: Counter[str] = Counter()
        tf_total: Counter[str] = Counter()

        for toks in docs:
            tf_total.update(toks)
            df_counter.update(set(toks))

        candidates = [
            tok for tok, df in df_counter.items() if df >= self.min_df
        ]
        candidates.sort(key=lambda t: (-tf_total[t], t))
        selected = candidates[: self.max_features]

        self.vocab_ = {tok: idx for idx, tok in enumerate(selected)}
        self.idf_ = np.array(
            [math.log((1.0 + n_docs) / (1.0 + df_counter[tok])) + 1.0 for tok in selected],
            dtype=np.float64,
        )
        return self

    def transform(self, texts: Iterable[str]) -> sparse.csr_matrix:
        rows, cols, data = [], [], []
        n_docs = 0
        for row_idx, text in enumerate(texts):
            n_docs += 1
            counts = Counter(tokenize_code(text))
            row_vals = []
            for tok, cnt in counts.items():
                col_idx = self.vocab_.get(tok)
                if col_idx is not None:
                    val = (1.0 + math.log(cnt)) * self.idf_[col_idx]
                    row_vals.append((col_idx, val))
            norm = math.sqrt(sum(v * v for _, v in row_vals)) or 1.0
            for col_idx, val in row_vals:
                rows.append(row_idx)
                cols.append(col_idx)
                data.append(val / norm)
        return sparse.csr_matrix(
            (data, (rows, cols)),
            shape=(n_docs, len(self.vocab_)),
            dtype=np.float64,
        )

    def fit_transform(self, texts: Iterable[str]) -> sparse.csr_matrix:
        text_list = list(texts)
        return self.fit(text_list).transform(text_list)


class VulnerabilityFeaturePipeline:
    """Pipeline reproducible: TF-IDF léxico + características estáticas estandarizadas + one-hot de lenguaje."""

    def __init__(self, max_tfidf_features: int = 1800, min_df: int = 2) -> None:
        self.tfidf = TfidfCodeVectorizer(max_features=max_tfidf_features, min_df=min_df)
        self.static_mean_: np.ndarray | None = None
        self.static_std_: np.ndarray | None = None
        self.languages = list(LANGUAGES)

    def _encode_lang(self, languages: Iterable[str]) -> np.ndarray:
        lang_list = list(languages)
        mat = np.zeros((len(lang_list), len(self.languages)), dtype=np.float64)
        lang_to_idx = {l: i for i, l in enumerate(self.languages)}
        for i, lang in enumerate(lang_list):
            idx = lang_to_idx.get((lang or "").lower())
            if idx is not None:
                mat[i, idx] = 1.0
        return mat

    def _extract_static_matrix(self, codes: Iterable[str]) -> np.ndarray:
        return np.array([extract_static_features_single(c) for c in codes], dtype=np.float64)

    def fit(self, codes: Iterable[str], languages: Iterable[str]) -> "VulnerabilityFeaturePipeline":
        code_list = list(codes)
        self.tfidf.fit(code_list)
        static_mat = self._extract_static_matrix(code_list)
        self.static_mean_ = static_mat.mean(axis=0)
        std = static_mat.std(axis=0)
        std[std < 1e-8] = 1.0
        self.static_std_ = std
        return self

    def transform(self, codes: Iterable[str], languages: Iterable[str]) -> sparse.csr_matrix:
        code_list = list(codes)
        lang_list = list(languages)
        x_tfidf = self.tfidf.transform(code_list)
        static_mat = self._extract_static_matrix(code_list)
        static_scaled = (static_mat - self.static_mean_) / self.static_std_
        lang_mat = self._encode_lang(lang_list)
        x_dense = np.hstack([static_scaled, lang_mat])
        return sparse.hstack([x_tfidf, sparse.csr_matrix(x_dense)], format="csr")

    def fit_transform(self, codes: Iterable[str], languages: Iterable[str]) -> sparse.csr_matrix:
        code_list = list(codes)
        lang_list = list(languages)
        return self.fit(code_list, lang_list).transform(code_list, lang_list)

    def get_feature_summary(self) -> dict:
        return {
            "tfidf_vocab_size": len(self.tfidf.vocab_),
            "static_feature_count": len(STATIC_FEATURE_NAMES),
            "language_onehot_count": len(self.languages),
            "total_features": len(self.tfidf.vocab_) + len(STATIC_FEATURE_NAMES) + len(self.languages),
            "static_feature_names": STATIC_FEATURE_NAMES,
        }
