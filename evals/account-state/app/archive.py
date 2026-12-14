from dataclasses import dataclass

from directory import Account, console_access


@dataclass(frozen=True)
class Entry:
    workspace: str
    text: str


def open_console(account: Account) -> str:
    if not console_access(account):
        raise PermissionError
    return "Archive console"


def read_entry(account: Account, entry_id: str, entries: dict[str, Entry]) -> str:
    open_console(account)
    entry = entries[entry_id]
    if entry.workspace not in account.workspaces:
        raise PermissionError
    return entry.text
