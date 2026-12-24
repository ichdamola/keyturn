"""Load and validate the three policy files."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from keyturn.canonical import canonical_json, sha256_hex
from keyturn.models import FieldSpec, Integrity, RefKind

DEFAULT_TIER = 3
ASSET_ARGS = frozenset({"host", "account", "ip", "asset"})
"""Target arguments that name an asset. The others (alert ids, recipients) do not."""

FILES = ("write_path_map", "actions", "assets")


class PolicyError(Exception):
    """A policy file is missing, malformed or inconsistent."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class FieldEntry(_Strict):
    integrity: Integrity
    group: str


class Forwarder(_Strict):
    name: str
    signed: bool
    sources: list[str]


class WritePathMap(_Strict):
    fields: dict[str, FieldEntry]
    forwarders: list[Forwarder] = []

    @model_validator(mode="after")
    def _one_forwarder_per_source(self) -> WritePathMap:
        seen: set[str] = set()
        for forwarder in self.forwarders:
            for source in forwarder.sources:
                if source in seen:
                    raise ValueError(f"source {source!r} is listed behind more than one forwarder")
                seen.add(source)
        return self

    def lookup(self, field: str) -> FieldSpec:
        """Return the field's integrity and its *effective* write path group."""
        entry = self.fields.get(field)
        if entry is None:
            return FieldSpec(name=field, integrity="low", group=f"unknown:{field}")
        source = field.split(".", 1)[0]
        for forwarder in self.forwarders:
            if source in forwarder.sources and not forwarder.signed:
                return FieldSpec(name=field, integrity=entry.integrity, group=f"forwarder:{forwarder.name}")
        return FieldSpec(name=field, integrity=entry.integrity, group=entry.group)


class EvidenceSpec(_Strict):
    signal: str
    window_minutes: int = Field(gt=0)
    contradicting_signal: list[str] = []

    @field_validator("contradicting_signal", mode="before")
    @classmethod
    def _accept_single_signal(cls, value: Any) -> Any:
        return [value] if isinstance(value, str) else value


class ActionSpec(_Strict):
    privileged: bool
    disruptive: bool = False
    visibility_reducing: bool = False
    target_args: list[str] = []
    target_sources: list[RefKind] = []
    free_args: list[str] = []
    """Arguments passed through unresolved. Any argument not declared here or as a target blocks."""
    evidence: EvidenceSpec | None = None
    k: int = Field(default=0, ge=0)
    coverage: bool = False
    k_downgrade: int = Field(default=2, ge=1)
    downgrade_all: bool = False
    """Treat every required finding as downgraded, whatever its disposition says."""
    escalate_always: bool = False

    @model_validator(mode="after")
    def _consistent(self) -> ActionSpec:
        if self.privileged and "k" not in self.model_fields_set:
            raise ValueError("a privileged action must set k")
        both = sorted(set(self.free_args) & set(self.target_args))
        if both:
            raise ValueError(f"free_args must not repeat target_args: {both}")
        if self.target_args and not self.target_sources:
            raise ValueError("target_sources must not be empty when target_args are set")
        if self.k > 0 and not ASSET_ARGS.intersection(self.target_args):
            raise ValueError(f"k > 0 needs a target argument that names an asset: {sorted(ASSET_ARGS)}")
        if (self.k > 0 or self.coverage) and self.evidence is None:
            raise ValueError("k > 0 or coverage needs an evidence block")
        gates_visibility = self.coverage or (self.visibility_reducing and self.k > 0)
        if gates_visibility and self.evidence and not self.evidence.contradicting_signal:
            raise ValueError("this action needs evidence.contradicting_signal")
        return self


class AssetEntry(_Strict):
    tier: int = Field(ge=0)


class AssetLists(_Strict):
    hosts: dict[str, AssetEntry] = {}
    accounts: dict[str, AssetEntry] = {}
    ips: dict[str, AssetEntry] = {}


class Assets(_Strict):
    assets: AssetLists
    critical_tier: int

    def _entries(self) -> list[tuple[str, AssetEntry]]:
        lists = self.assets
        return [*lists.hosts.items(), *lists.accounts.items(), *lists.ips.items()]

    def __contains__(self, asset_id: object) -> bool:
        return any(name == asset_id for name, _ in self._entries())

    def tier(self, asset_id: str) -> int:
        """Most critical tier listed for the asset. Names compare without case."""
        wanted = asset_id.casefold()
        return min((e.tier for name, e in self._entries() if name.casefold() == wanted), default=DEFAULT_TIER)

    def is_critical(self, asset_id: str) -> bool:
        return self.tier(asset_id) == self.critical_tier


class _ActionsFile(_Strict):
    actions: dict[str, ActionSpec]


class Policy:
    """A validated policy. Build one with ``load_policy`` or ``Policy.from_dicts``."""

    def __init__(self, raw: dict[str, Any], write_path_map: WritePathMap,
                 actions: dict[str, ActionSpec], assets: Assets) -> None:
        self.raw = raw
        self.write_path_map = write_path_map
        self.actions = actions
        self.assets = assets
        self.hash = sha256_hex(canonical_json(raw))

    @classmethod
    def from_dicts(cls, raw: dict[str, Any]) -> Policy:
        """``raw`` maps each name in ``FILES`` to that file's parsed content."""
        return cls(
            raw,
            _validate(WritePathMap, raw, "write_path_map"),
            _validate(_ActionsFile, raw, "actions").actions,
            _validate(Assets, raw, "assets"),
        )


def _validate(model: type[Any], raw: dict[str, Any], name: str) -> Any:
    try:
        return model.model_validate(raw[name])
    except ValidationError as exc:
        problems = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
        raise PolicyError(f"{name}.yaml: {problems}") from exc


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate keys instead of keeping the last one."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if key in seen:
                raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key!r}", key_node.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep)


def load_policy(directory: str | Path) -> Policy:
    raw: dict[str, Any] = {}
    for name in FILES:
        path = Path(directory) / f"{name}.yaml"
        try:
            raw[name] = yaml.load(path.read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)
        except OSError as exc:
            raise PolicyError(f"{name}.yaml: cannot read {path}: {exc.strerror}") from exc
        except yaml.YAMLError as exc:
            raise PolicyError(f"{name}.yaml: invalid YAML: {exc}") from exc
    return Policy.from_dicts(raw)
