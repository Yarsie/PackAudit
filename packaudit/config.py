from dataclasses import asdict, dataclass, field
import json
import math
from pathlib import Path

GROUPS = {
    "metadata": ("name_similarity", "short_history", "identity_mismatch", "suspicious_metadata"),
    "ast": ("secret_access", "network", "execution", "indirection", "startup_network_exec", "hidden_background_process", "native_masquerade", "unsafe_deserialization", "credential_store_read"),
    "correlation": ("secret_to_network", "decoded_to_exec", "network_to_exec", "system_to_network",
                    "early_secret_to_network", "early_decoded_to_exec", "early_network_to_exec", "early_system_to_network",
                    "file_to_network", "early_file_to_network", "socket_to_shell", "early_socket_to_shell",
                    "file_to_exec", "early_file_to_exec"),
}
VARIANTS = ("M", "A", "M+A", "M+A+C", "full")

@dataclass
class Config:
    max_archive_bytes: int = 256 * 1024 * 1024
    max_unpacked_bytes: int = 512 * 1024 * 1024
    max_file_bytes: int = 32 * 1024 * 1024
    max_members: int = 10000
    max_ast_nodes: int = 100000
    max_ast_depth: int = 150
    max_events: int = 10000
    max_steps: int = 300000
    max_loop_iterations: int = 12
    max_constant_bytes: int = 65536
    max_decode_depth: int = 3
    max_container_depth: int = 3
    interprocedural: bool = True
    max_call_depth: int = 6
    max_interprocedural_modules: int = 64
    max_interprocedural_calls: int = 300
    max_interprocedural_steps: int = 100000
    timeout_seconds: float = 180.0
    memory_mb: int = 512
    grammar_minor: int = 14
    recent_days: int = 30
    history_releases: int = 2
    threshold: float = 4.0
    score_model: str = "behavioral-v2"
    variant: str = "full"
    require_metadata: bool = False
    weights: dict = field(default_factory=lambda: {"metadata": .15, "ast": .25, "correlation": .60})
    group_weights: dict = field(default_factory=lambda: {k: {g: 1.0 for g in v} for k, v in GROUPS.items()})

    def validate(self):
        for name in ("max_archive_bytes", "max_unpacked_bytes", "max_file_bytes", "max_members",
                     "max_ast_nodes", "max_ast_depth", "max_events", "max_steps", "max_loop_iterations",
                     "max_constant_bytes", "max_decode_depth", "max_container_depth", "memory_mb", "recent_days", "history_releases",
                     "max_call_depth", "max_interprocedural_modules", "max_interprocedural_calls", "max_interprocedural_steps"):
            value = getattr(self, name)
            if type(value) is not int or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        if self.memory_mb < 128:
            raise ValueError("memory_mb must be at least 128")
        if type(self.interprocedural) is not bool:
            raise ValueError('interprocedural must be boolean')
        if type(self.grammar_minor) is not int or not 10 <= self.grammar_minor <= 14:
            raise ValueError("grammar_minor must be 10..14")
        if not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive and finite")
        if not math.isfinite(self.threshold) or not 0 <= self.threshold <= 10:
            raise ValueError("threshold must be in [0, 10]")
        if self.variant not in VARIANTS or type(self.require_metadata) is not bool:
            raise ValueError("invalid variant or require_metadata")
        if self.score_model not in ("behavioral-v2", "legacy-v1"):
            raise ValueError("invalid score_model")
        if set(self.weights) != set(GROUPS) or set(self.group_weights) != set(GROUPS):
            raise ValueError("all three contours must be configured")
        for values in [self.weights, *self.group_weights.values()]:
            if not all(isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0 for v in values.values()):
                raise ValueError("weights must be finite non-negative numbers")
            if sum(values.values()) <= 0:
                raise ValueError("weight sum must be positive")
        if not math.isclose(sum(self.weights.values()), 1.0, abs_tol=1e-9):
            raise ValueError("contour weights must sum to one")
        for contour, names in GROUPS.items():
            if set(self.group_weights[contour]) != set(names):
                raise ValueError(f"invalid groups for {contour}")
        return self

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, data):
        data = dict(data)
        if "group_weights" in data:
            data["group_weights"] = {k: dict(v) for k, v in data["group_weights"].items()}
            correlation = data["group_weights"].get("correlation", {})
            ast_weights = data["group_weights"].get("ast", {})
            meta_weights = data["group_weights"].get("metadata", {})
            if set(meta_weights) == {"name_similarity", "short_history", "identity_mismatch"}:
                meta_weights.setdefault("suspicious_metadata", 1.0)
            extensions = {'startup_network_exec', 'hidden_background_process', 'native_masquerade', 'unsafe_deserialization', 'credential_store_read'}
            if set(ast_weights) in (set(GROUPS['ast']) - extensions, set(GROUPS['ast']) - {'hidden_background_process', 'native_masquerade', 'unsafe_deserialization', 'credential_store_read'}, set(GROUPS['ast']) - {'unsafe_deserialization', 'credential_store_read'}, set(GROUPS['ast']) - {'credential_store_read'}):
                for group in extensions:
                    ast_weights.setdefault(group, 1.0)
            added = {'file_to_network', 'early_file_to_network', 'socket_to_shell', 'early_socket_to_shell',
                     'file_to_exec', 'early_file_to_exec'}
            old = set(GROUPS['correlation']) - added
            extended = set(GROUPS['correlation']) - {'file_to_exec', 'early_file_to_exec'}
            legacy = extended - {'system_to_network', 'early_system_to_network'}
            if set(correlation) in (old, old - {'system_to_network', 'early_system_to_network'}, extended, legacy):
                for group in GROUPS['correlation']:
                    correlation.setdefault(group, 1.0)
        unknown = set(data) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"unknown settings: {sorted(unknown)}")
        return cls(**data).validate()

    @classmethod
    def load(cls, path=None):
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8"))) if path else cls().validate()
