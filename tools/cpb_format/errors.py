"""The error a reader of the message format raises for a message a receiver discards."""

from __future__ import annotations


class FormatError(ValueError):
    """A message a receiver discards: the section of the format, and the check of api.md A.5 where
    the text makes it one of them (a malformed message, a wrong length); None where the text only
    says that the device discards it."""

    def __init__(self, check: str | None, section: str, detail: str) -> None:
        super().__init__(f"{check} (format {section}): {detail}")
        self.check = check
        self.section = section
        self.detail = detail
