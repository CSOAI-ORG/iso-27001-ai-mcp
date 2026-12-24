# Thin compatibility shim: meok_auth re-exports auth_middleware symbols.
from .auth_middleware import check_access, get_tier_from_api_key, Tier, TIER_LIMITS
