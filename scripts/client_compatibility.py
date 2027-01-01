"""Offline client fingerprint registry. Never opens a process or contacts DWS.

New fingerprints require a reviewed adapter and separate runtime acceptance.
Version labels are diagnostic only: they never authorize a native memory read.
"""
from dataclasses import dataclass
import hashlib


@dataclass(frozen=True)
class ClientProfile:
    id: str
    tested_version: str
    dll_sha256: str
    capabilities: tuple[str, ...]
    validation: str = 'unverified'


LEGACY_PROFILE = ClientProfile(
    'windows-x64-261015001',
    '9.0.2.261015001',
    '23bf21eec6a50c69388089e7ddeb22b573439c36f4c9be4c396d719a3f375d77',
    ('ding_key_provider', 'conversation_identity', 'typed_messages'),
    'runtime_sample_verified',
)
CLIENT_261018001 = ClientProfile(
    'windows-x64-261018001',
    '9.0.2.261018001',
    'e535c42ef08e3e32caaab1b7a444420a00a590fe233eb56f4a74d79bca42e641',
    ('ding_key_provider', 'conversation_identity', 'typed_messages'),
    'runtime_batch_reported',
)
CLIENT_261021001 = ClientProfile(
    'windows-x64-261021001',
    '9.0.4.261021001',
    '8aa52c083e22e4847293ad91d857b486786277fb259c646f10802e04b91e3cee',
    ('ding_key_provider', 'conversation_identity', 'typed_messages'),
    'runtime_sample_verified',
)
CLIENT_261029005 = ClientProfile(
    'windows-x64-261029005',
    '9.0.5.261029005',
    '8a6d527a33b8582bbd29b88fe758e480093d572b5e79012eaab075847929d2df',
    ('ding_key_provider', 'conversation_identity'),
    'runtime_sample_verified',
)
CLIENT_261117008 = ClientProfile(
    'windows-x64-261117008',
    '9.0.10.261117008',
    'f53135f7adaf6ab38c242800c2ece36029728b3c09cfb844956e0ed6e92bff89',
    ('ding_key_provider', 'conversation_identity'),
    'runtime_sample_verified',
)
CLIENT_261221001 = ClientProfile(
    'windows-x64-261221001',
    '9.0.18.261221001',
    'd1c30a6d086516fe0d1ed589a5e4a047cf09a66b3d190fa05f0f5ad7a6bc40d2',
    ('ding_key_provider', 'conversation_identity'),
    'runtime_sample_verified',
)
CLIENT_261229012 = ClientProfile(
    'windows-x64-261229012',
    '9.0.20.261229012',
    '5964d1a0eefacbcc907f96c75306c2a96b398412c9fa7acc4632152fc31e0468',
    ('ding_key_provider', 'conversation_identity'),
    'runtime_sample_verified',
)
PROFILES = (LEGACY_PROFILE, CLIENT_261018001, CLIENT_261021001, CLIENT_261029005,
            CLIENT_261117008, CLIENT_261221001, CLIENT_261229012)


class ClientCompatibilityError(ValueError):
    def __init__(self, reason, diagnostic):
        super().__init__(reason)
        self.reason = reason
        self.diagnostic = diagnostic


def assess_fingerprint(dll_sha256):
    """Only allowlisted fields; caller paths, process/account IDs are excluded."""
    matches = [p for p in PROFILES if p.dll_sha256 == dll_sha256]
    profile = matches[0] if len(matches) == 1 else None
    return {
        'status': 'recognized' if profile else 'unsupported',
        'reason': None if profile else (
            'ambiguous_client_profile' if matches else 'unsupported_client_fingerprint'),
        'dll_sha256': dll_sha256,
        'profile_id': profile.id if profile else None,
        'tested_client_version': profile.tested_version if profile else None,
        'adapter_validation': profile.validation if profile else None,
        'capabilities': list(profile.capabilities) if profile else [],
        'supported_profiles': [
            {'id': p.id, 'tested_client_version': p.tested_version,
             'dll_sha256': p.dll_sha256, 'capabilities': list(p.capabilities),
             'adapter_validation': p.validation}
            for p in PROFILES
        ],
        'validation_stage': 'disk_fingerprint',
        'runtime_validation_performed': False,
        'key_lookup_attempted': False,
        'key_availability': 'not_assessed',
    }


def require_binary(raw, capability, *, adapter_profile=LEGACY_PROFILE.id):
    """Guard a concrete adapter, not just membership in a future allowlist."""
    result = assess_fingerprint(hashlib.sha256(raw).hexdigest())
    reason = result['reason']
    if not reason and result['profile_id'] != adapter_profile:
        reason = 'client_adapter_not_implemented'
    if not reason and capability not in result['capabilities']:
        reason = 'client_capability_not_supported'
    if reason:
        result.update(status='unsupported', reason=reason,
                      requested_capability=capability)
        raise ClientCompatibilityError(reason, result)
    return result
