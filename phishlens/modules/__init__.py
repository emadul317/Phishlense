"""Detection modules. ACTIVE_MODULES is the ordered list the engine runs."""
from .m1_auth import M1Authentication
from .m2_identity import M2Identity
from .m7_language import M7Language

ACTIVE_MODULES = [
    M1Authentication(),
    M2Identity(),
    M7Language(),
]
