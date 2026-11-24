import html
import math
import re
import urllib.parse
from collections import Counter

import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin


def decode_uri_iteratively(text, max_passes=2):
    current = str(text or "")
    for _ in range(max_passes):
        decoded = urllib.parse.unquote(current)
        if decoded == current:
            break
        current = decoded
    current = html.unescape(current).lower()
    return re.sub(r"\s+", " ", current).strip()


def shannon_entropy(text):
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


class LexicalSecurityExtractor(BaseEstimator, TransformerMixin):
    SPECIAL_CHARS_RE = re.compile(r"['\"<>;|$`{}\[\]\\=()]")
    HEX_ENC_RE = re.compile(r"%[0-9a-fA-F]{2}")
    DOUBLE_ENC_RE = re.compile(r"%25[0-9a-fA-F]{2}")
    TRAVERSAL_RE = re.compile(r"\.\./|\.\.\\|\.\.;|%2e%2e", re.IGNORECASE)
    SHELL_CHAIN_RE = re.compile(r"\|\||&&|;|\$\(|`")
    REMOTE_SCHEME_RE = re.compile(
        r"(?:http|https|file|gopher|dict|php|expect|jar|ldap|rmi)://",
        re.IGNORECASE,
    )
    EXEC_EXT_RE = re.compile(
        r"\.(?:php|phtml|jsp|jspx|asp|aspx|exe|scr|sh|bat|ps1|cgi)(?:$|[\?&#])",
        re.IGNORECASE,
    )
    FORMULA_PREFIX_RE = re.compile(
        r"(?:^|[?&][^=]+=)[=+\-@](?:cmd|sum|hyper|import|dde)",
        re.IGNORECASE,
    )
    TEMPLATE_RE = re.compile(r"\{\{|\}\}|\$\{|<%|%>|#\{")
    PROTO_JNDI_RE = re.compile(
        r"__proto__|constructor\[prototype\]|jndi:|ro0ab",
        re.IGNORECASE,
    )

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        features = []
        for idx in range(len(X)):
            raw = str(X.iloc[idx]["raw_uri"])
            clean = str(X.iloc[idx]["clean_uri"])
            length = len(raw)
            special_count = len(self.SPECIAL_CHARS_RE.findall(clean))
            special_ratio = special_count / max(length, 1)
            query_params = clean.count("&") + (1 if "?" in clean else 0)
            path_depth = clean.split("?")[0].count("/")
            digit_count = sum(ch.isdigit() for ch in clean)
            digit_ratio = digit_count / max(length, 1)

            row_feats = [
                float(length),
                shannon_entropy(clean),
                float(special_count),
                special_ratio,
                float(query_params),
                float(path_depth),
                digit_ratio,
                float(len(self.HEX_ENC_RE.findall(raw))),
                1.0 if self.DOUBLE_ENC_RE.search(raw) else 0.0,
                1.0 if "%00" in raw.lower() or "\x00" in clean else 0.0,
                1.0 if self.TRAVERSAL_RE.search(clean) or self.TRAVERSAL_RE.search(raw) else 0.0,
                1.0 if self.SHELL_CHAIN_RE.search(clean) else 0.0,
                1.0 if self.REMOTE_SCHEME_RE.search(clean) else 0.0,
                1.0 if self.EXEC_EXT_RE.search(clean) else 0.0,
                1.0 if self.FORMULA_PREFIX_RE.search(clean) else 0.0,
                1.0 if self.TEMPLATE_RE.search(clean) else 0.0,
                1.0 if self.PROTO_JNDI_RE.search(clean) else 0.0,
            ]
            features.append(row_feats)

        return np.asarray(features, dtype=np.float64)


def prepare_feature_frame(df, uri_col="uri"):
    out = pd.DataFrame(index=df.index)
    out["raw_uri"] = df[uri_col].fillna("").astype(str)
    out["clean_uri"] = out["raw_uri"].apply(decode_uri_iteratively)
    return out