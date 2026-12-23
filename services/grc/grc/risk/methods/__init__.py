"""The ISRM method plug-ins, by name (A-05). Adding a method = one new file + one line here."""
from __future__ import annotations

from grc.risk.methods.base import RiskMethod, RiskScore
from grc.risk.methods.ebios_rm import EbiosRm
from grc.risk.methods.iso27005_nist80030 import Iso27005Nist80030
from grc.risk.methods.octave_allegro import OctaveAllegro

METHODS: dict[str, RiskMethod] = {m.name: m for m in (Iso27005Nist80030(), OctaveAllegro(), EbiosRm())}

__all__ = ["METHODS", "RiskMethod", "RiskScore"]
