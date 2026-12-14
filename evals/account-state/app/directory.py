from dataclasses import dataclass


@dataclass(frozen=True)
class Account:
    active: bool
    role: str
    workspaces: frozenset[str]


def console_access(account: Account) -> bool:
    if account.role == "maintainer":
        return True
    return account.active
