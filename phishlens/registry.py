"""Central place to get the active module list (keeps CLI/UI in sync)."""
from .modules import ACTIVE_MODULES

def get_modules():
    return ACTIVE_MODULES
