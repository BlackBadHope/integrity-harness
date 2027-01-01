"""Request-local, read-only AL admission. No canonical writes or ambient identity.

The admitted local broker is the identity authority within the existing reader
trust boundary. The proof authenticates transport binding, not target authority.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import re

PROTOCOL = 'integrity-reader-session/v1'
MAX_TTL_SECONDS = 300
HEX = re.compile(r'[a-f0-9]{64}\Z')
DIGEST = re.compile(r'sha256:[a-f0-9]{64}\Z')
KEYS = {'protocol', 'identity_hashes', 'agent_product', 'agent_id', 'session_id',
        'turn_ref_digest', 'prompt_sha256', 'declared_at', 'expires_at',
        'external_action_authority'}
_KEYS_FROZEN = frozenset(KEYS)
_ANTIGRAVITY_KEYS = frozenset(KEYS | {'agent_vendor', 'model_name'})
_IDENTITY_HASH_KEYS = frozenset({'machine_id', 'thread_id', 'turn_id'})
_ALLOWED_PRODUCTS = frozenset({'codex', 'claude', 'ide_host'})
_ZERO_TD = dt.timedelta(0)
_MAX_TTL_TD = dt.timedelta(seconds=MAX_TTL_SECONDS)
_PROOF_PREFIX = PROTOCOL.encode('utf-8') + b'\0'
_CANONICAL_ENCODER = json.JSONEncoder(
    sort_keys=True,
    ensure_ascii=False,
    separators=(',', ':'),
    allow_nan=False,
)
_JSON_DECODER = json.JSONDecoder()


class ReadSessionError(ValueError):
    pass


def canonical(value):
    return _CANONICAL_ENCODER.encode(value).encode('utf-8')


def timestamp(value):
    if not isinstance(value, str) or len(value) > 40:
        raise ReadSessionError('reader session timestamp invalid')
    try:
        result = dt.datetime.fromisoformat(value)
    except ValueError:
        raise ReadSessionError('reader session timestamp invalid') from None
    tz = result.tzinfo
    if tz is not dt.timezone.utc and (tz is None or result.utcoffset() != _ZERO_TD):
        raise ReadSessionError('reader session requires UTC')
    return result


def validate(value, *, prompt_sha256=None, turn_ref_digest=None, now=None):
    if not isinstance(value, dict):
        raise ReadSessionError('reader session shape invalid')
    product = value.get('agent_product')
    is_ide_host = product == 'ide_host'
    if value.keys() != (_ANTIGRAVITY_KEYS if is_ide_host else _KEYS_FROZEN):
        raise ReadSessionError('reader session shape invalid')
    hashes = value['identity_hashes']
    if (value['protocol'] != PROTOCOL
            or not isinstance(hashes, dict)
            or hashes.keys() != _IDENTITY_HASH_KEYS
            or product not in _ALLOWED_PRODUCTS
            or value['external_action_authority'] is not False):
        raise ReadSessionError('reader session identity invalid')
    machine_id = hashes['machine_id']
    thread_id = hashes['thread_id']
    turn_id = hashes['turn_id']
    if (not isinstance(machine_id, str) or not HEX.fullmatch(machine_id)
            or not isinstance(thread_id, str) or not HEX.fullmatch(thread_id)
            or not isinstance(turn_id, str) or not HEX.fullmatch(turn_id)):
        raise ReadSessionError('reader session identity invalid')
    if is_ide_host and value['agent_vendor'] != vendor_for_model(value['model_name']):
        raise ReadSessionError('reader session model vendor mismatch')
    expected_agent = product + ':' + machine_id
    expected_session = 'reader:' + expected_agent + ':' + thread_id
    prompt_hash = value['prompt_sha256']
    turn_ref = value['turn_ref_digest']
    if (value['session_id'] != expected_session or value['agent_id'] != expected_agent
            or not isinstance(prompt_hash, str)
            or not HEX.fullmatch(prompt_hash)
            or not isinstance(turn_ref, str)
            or not DIGEST.fullmatch(turn_ref)
            or (prompt_sha256 is not None and prompt_hash != prompt_sha256)
            or (turn_ref_digest is not None and turn_ref != turn_ref_digest)):
        raise ReadSessionError('reader session binding mismatch')
    declared_at = value['declared_at']
    expires_at = value['expires_at']
    start, end = timestamp(declared_at), timestamp(expires_at)
    current = now if now is not None else dt.datetime.now(dt.timezone.utc)
    delta = end - start
    if delta <= _ZERO_TD or delta > _MAX_TTL_TD or not start <= current < end:
        raise ReadSessionError('reader session expired or outside its window')
    result = {
        'protocol': PROTOCOL,
        'identity_hashes': {
            'machine_id': machine_id,
            'thread_id': thread_id,
            'turn_id': turn_id,
        },
        'agent_product': product,
        'agent_id': expected_agent,
        'session_id': expected_session,
        'turn_ref_digest': turn_ref,
        'prompt_sha256': prompt_hash,
        'declared_at': declared_at,
        'expires_at': expires_at,
        'external_action_authority': False,
    }
    if is_ide_host:
        model_name = value['model_name']
        if isinstance(model_name, str) or model_name is None:
            result['agent_vendor'] = value['agent_vendor']
            result['model_name'] = model_name
            return result
        return _JSON_DECODER.decode(_CANONICAL_ENCODER.encode(value))
    return result


def issue(envelope, *, product, model_name=None, now=None):
    """Called only after native claim/owning-head revalidation by the broker."""
    current = now if now is not None else dt.datetime.now(dt.timezone.utc)
    hashes = envelope['native_identity_hashes']
    end = min(timestamp(envelope['expires_utc']), current + dt.timedelta(seconds=MAX_TTL_SECONDS))
    value = {'protocol': PROTOCOL, 'identity_hashes': hashes, 'agent_product': product,
             'agent_id': product + ':' + hashes['machine_id'],
             'session_id': 'reader:' + product + ':' + hashes['machine_id'] + ':' + hashes['thread_id'],
             'turn_ref_digest': envelope['turn_ref_digest'], 'prompt_sha256': envelope['prompt_sha256'],
             'declared_at': current.isoformat().replace('+00:00', 'Z'),
             'expires_at': end.isoformat().replace('+00:00', 'Z'),
             'external_action_authority': False}
    if product == 'ide_host':
        value.update(model_name=model_name, agent_vendor=vendor_for_model(model_name))
    return validate(value, now=current)


def renew(original, *, now=None, cap_expires_at=None):
    """Issue a fresh 300s per-request reader_session bound to the exact immutable turn identity.

    Never raises MAX_TTL_SECONDS (300); enforces declared_at >= original declared_at and caps
    expires_at by cap_expires_at (e.g., recovery capsule expiry) when provided.
    """
    if not isinstance(original, dict):
        raise ReadSessionError('reader session original invalid')
    orig_start = timestamp(original.get('declared_at'))
    current = now if now is not None else dt.datetime.now(dt.timezone.utc)
    if current.tzinfo is None or current.utcoffset() != dt.timedelta(0):
        raise ReadSessionError('reader session requires UTC')
    if current < orig_start:
        raise ReadSessionError('reader session renewal clock before original declaration')
    end = current + dt.timedelta(seconds=MAX_TTL_SECONDS)
    if cap_expires_at is not None:
        cap_dt = (
            dt.datetime.fromtimestamp(cap_expires_at, tz=dt.timezone.utc)
            if isinstance(cap_expires_at, (int, float))
            else timestamp(cap_expires_at)
        )
        if cap_dt <= current:
            raise ReadSessionError('reader session renewal window expired')
        end = min(end, cap_dt)
    renewed = dict(original)
    renewed['declared_at'] = current.isoformat().replace('+00:00', 'Z')
    renewed['expires_at'] = end.isoformat().replace('+00:00', 'Z')
    renewed['external_action_authority'] = False
    return validate(
        renewed,
        prompt_sha256=original.get('prompt_sha256'),
        turn_ref_digest=original.get('turn_ref_digest'),
        now=current,
    )


def request_proof(declaration, *, snapshot_event_id, token):
    if not isinstance(token, str) or not token:
        raise ReadSessionError('reader session authentication required')
    if isinstance(snapshot_event_id, bool) or not isinstance(snapshot_event_id, int) or snapshot_event_id < 1:
        raise ReadSessionError('reader session snapshot invalid')
    material = {'declaration': declaration, 'snapshot_event_id': snapshot_event_id}
    mac = hmac.new(token.encode('utf-8'), _PROOF_PREFIX, hashlib.sha256)
    mac.update(canonical(material))
    return mac.hexdigest()


def accept(payload, *, token, now=None):
    """Authenticate before AL projection/recall; proof never leaves this request."""
    if not isinstance(payload, dict) or set(payload) != {'declaration', 'proof', 'snapshot_event_id'}:
        raise ReadSessionError('reader session request invalid')
    declaration = validate(payload['declaration'], now=now)
    proof = payload.get('proof')
    expected = request_proof(declaration, snapshot_event_id=payload['snapshot_event_id'], token=token)
    if not isinstance(proof, str) or not hmac.compare_digest(expected, proof):
        raise ReadSessionError('reader session proof mismatch')
    return declaration


_PRODUCT_VENDORS = {
    'codex': 'OpenAI',
    'claude': 'Anthropic',
}


def speaker(declaration):
    product = declaration['agent_product']
    if product == 'ide_host':
        vendor = declaration['agent_vendor']
    elif product in _PRODUCT_VENDORS:
        vendor = _PRODUCT_VENDORS[product]
    else:
        raise ReadSessionError('reader session product unsupported')
    return {'agent_id': declaration['agent_id'], 'agent_product': product,
            'agent_vendor': vendor,
            'admission_id': 'sha256:' + hashlib.sha256(canonical(declaration)).hexdigest(),
            'admission_declared_at': declaration['declared_at'],
            'admission_expires_at': declaration['expires_at'],
            'capability_class': ['context-read'], 'admitted_agents': []}


def vendor_for_model(model_name):
    """Owner identity contract; never infer a vendor for an unknown model."""
    if isinstance(model_name, str) and 0 < len(model_name) <= 128:
        if model_name.startswith('gemini-'):
            return 'Google'
        if model_name.startswith('claude-'):
            return 'Anthropic'
    raise ReadSessionError('reader session model unsupported')
