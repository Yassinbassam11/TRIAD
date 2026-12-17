"""Synthetic users, roles and which pages each role may open (H-11, SRS M01-06).

There is no real login in the lab: the user picker selects one of these synthetic users. The rule "each role sees
only its pages" is enforced twice: the navigation lists only allowed pages, and every page calls `require()` first.
To add a workspace page (O-08 SOC, A-10 GRC): put the file in console/views/ and add one line to PAGES.
(The folder must not be called pages/: Streamlit would then lose the first user pick after a server start.)
"""

from dataclasses import dataclass
from typing import Final

ROLES: Final = {
    "red_operator": "Red Operator",
    "soc_analyst": "SOC Analyst",
    "ciso": "CISO / Risk Owner",
    "admin": "Admin",
}

# Synthetic users only (CLAUDE.md: synthetic data). Two CISOs: nobody may sign their own treatment proposal (A-08).
USERS: Final = {
    "r.operator": "red_operator",
    "s.analyst": "soc_analyst",
    "c.owner": "ciso",
    "r.owner": "ciso",
    "a.admin": "admin",
}


@dataclass(frozen=True)
class Page:
    key: str
    file: str          # relative to console/app.py
    title: str
    roles: frozenset[str]
    owner: str         # task that builds the page


EVERYONE: Final = frozenset(ROLES)
PAGES: Final = (
    Page("home", "views/home.py", "Home", EVERYONE, "H-11"),
    Page("red_operator", "views/red_operator.py", "Red run", frozenset({"red_operator"}), "H-11 / Y-10"),
    Page("soc_analyst", "views/soc_analyst.py", "SOC alerts and approvals", frozenset({"soc_analyst"}), "O-08"),
    Page("ciso", "views/ciso.py", "GRC and sign-off", frozenset({"ciso"}), "A-10"),
    Page("admin", "views/admin.py", "Admin", frozenset({"admin"}), "H-11"),
)


def role_of(user: str) -> str:
    if user not in USERS:
        raise KeyError(f"unknown user {user!r}")
    return USERS[user]


def pages_for(role: str) -> list[Page]:
    if role not in ROLES:
        raise KeyError(f"unknown role {role!r}")
    return [page for page in PAGES if role in page.roles]


def can_open(role: str, page_key: str) -> bool:
    return any(page.key == page_key for page in pages_for(role))
