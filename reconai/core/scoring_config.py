"""Validated, content-addressed scoring policy. No environment or AI overrides."""

import hashlib
import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from reconai.version import RISK_ENGINE_VERSION


class ScoringConfig(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, allow_inf_nan=False)
    policy_version: Literal['reconai-native-1']
    severity: dict[str, float]
    importance: dict[str, float]
    asset_importance: dict[str, Literal['LOW', 'NORMAL', 'HIGH', 'CRITICAL']]
    factors: dict[str, str]
    cvss_share: float = Field(ge=0, le=1)
    kev_bonus: float = Field(ge=0, le=25)
    confidence_floor: float = Field(ge=0, le=1)
    applicability: dict[str, float]
    match_confidence: dict[str, float]
    freshness: dict[str, float]
    exposure: dict[str, float]
    exploitability: dict[str, dict[str, float]]
    unknown_exploitability: float = Field(ge=0, le=1)
    asset_tail: float = Field(ge=0, le=1)
    target_tail: float = Field(ge=0, le=1)
    tail_decay: float = Field(gt=0, lt=1)
    ratings: list[tuple[int, str]]
    top_limit: int = Field(ge=1, le=100)

    @model_validator(mode='after')
    def validate_policy(self):
        required = {
            'severity': {'critical', 'high', 'medium', 'low', 'info'},
            'importance': {'LOW', 'NORMAL', 'HIGH', 'CRITICAL'},
            'applicability': {'APPLICABLE', 'POTENTIALLY_APPLICABLE', 'UNKNOWN', 'NOT_APPLICABLE'},
            'match_confidence': {'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'},
            'freshness': {'FRESH', 'STALE', 'UNKNOWN'},
            'exposure': {'open', 'closed', 'unknown'},
        }
        for name, keys in required.items():
            values = getattr(self, name)
            if set(values) != keys:
                raise ValueError(f'{name}: incorrect policy keys')
            upper = 100 if name == 'severity' else 1.25 if name in {'importance', 'exposure'} else 1
            if any(not 0 <= value <= upper for value in values.values()):
                raise ValueError(f'{name}: values outside bounds')
        if self.severity['info'] != 0 or self.importance['NORMAL'] != 1:
            raise ValueError('Informational risk must be zero; NORMAL importance must be one')
        ordered = [self.severity[k] for k in ('critical', 'high', 'medium', 'low', 'info')]
        if ordered != sorted(ordered, reverse=True):
            raise ValueError('Severity weights must be ordered')
        expected = {'AV': {'N', 'A', 'L', 'P'}, 'PR': {'N', 'L', 'H'}, 'UI': {'N', 'R', 'P', 'A'}, 'AC': {'L', 'H'}}
        if set(self.exploitability) != set(expected):
            raise ValueError('Invalid exploitability metrics')
        for key, values in self.exploitability.items():
            if set(values) != expected[key] or any(not 0 <= v <= 1 for v in values.values()):
                raise ValueError('Invalid exploitability values')
        bands = [b for b, _ in self.ratings]
        if not bands or bands[-1] != 0 or bands != sorted(set(bands), reverse=True) or bands[0] > 100:
            raise ValueError('Invalid rating thresholds')
        from reconai.core.footprint import canonical
        if any(canonical(host)[1] != host for host in self.asset_importance):
            raise ValueError('Asset importance keys must be canonical hostnames/IPs')
        if 'asset' not in self.factors or any(not value for value in self.factors.values()):
            raise ValueError('Factors must be named')
        return self

    @property
    def engine_version(self):
        encoded = json.dumps(self.model_dump(), sort_keys=True, separators=(',', ':'), allow_nan=False)
        return f'{RISK_ENGINE_VERSION}:{hashlib.sha256(encoded.encode()).hexdigest()[:16]}'


def load_config():
    return ScoringConfig.model_validate_json(Path(__file__).with_name('scoring_config.json').read_text(encoding='utf-8'))
