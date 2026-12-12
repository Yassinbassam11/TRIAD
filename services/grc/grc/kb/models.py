"""One clause of a standard or law, as stored in data/standards/*.yaml.

The validators enforce the licence rules (D-015) in code, so a wrong record fails when it is loaded,
not later in a review.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Standard = Literal[
    "GDPR",
    "NIST_SP_800_53_R5",
    "NIST_SP_800_30_R1",
    "EG_PDPL_151_2020",
    "ISO_27001_2022",
    "ISO_42001_2023",
    "PCI_DSS_4_0_1",
]

# Licensed standards: only ID, title and our own summary may be stored (D-015).
LICENSED: frozenset[str] = frozenset({"ISO_27001_2022", "ISO_42001_2023", "PCI_DSS_4_0_1"})

TextType = Literal["official", "summary", "unofficial_translation"]


class Clause(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    clause_id: str = Field(pattern=r"^[A-Z0-9][A-Za-z0-9._()\-]+$")  # e.g. GDPR-Art32(1), NIST-AC-2
    standard: Standard
    ref: str  # how a human cites it, e.g. "Art. 32(1)" or "AC-2"
    title: str
    title_status: Literal["verified", "unverified"] = "verified"
    text: str = Field(min_length=20)  # English text used for embedding and for quoting
    text_ar: str | None = None  # Arabic original (PDPL)
    text_type: TextType
    source_url: str = Field(pattern=r"^https://")
    licence_note: str = Field(min_length=10)

    @model_validator(mode="after")
    def _licence_rules(self) -> Clause:
        if self.standard in LICENSED and self.text_type != "summary":
            raise ValueError(f"{self.clause_id}: {self.standard} is licensed; only our own summary is allowed (D-015)")
        if self.text_type == "unofficial_translation" and not self.text_ar:
            raise ValueError(f"{self.clause_id}: a translation must keep the original text in text_ar")
        return self

    def embedding_text(self) -> str:
        """Text that is embedded: reference, title and body (plus Arabic if present), so a query can match any."""
        parts = [f"{self.ref} {self.title}", self.text]
        if self.text_ar:
            parts.append(self.text_ar)
        return "\n".join(parts)
