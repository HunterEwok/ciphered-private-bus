<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (C) 2026 HunterEwok -->

# Terminology rules

[Vale](https://vale.sh) checks public text against the rules in `CPB/`; the configuration
is [`.vale.ini`](../../.vale.ini) and the check runs from
[`check_hygiene.py`](../scripts/check_hygiene.py). The files of this directory are not
checked against their own rules.

- `CPB/InternalRecords.yml`: references to numbered records kept outside the repository.
- `CPB/EarlierDraft.yml`: words of an earlier draft of the specification (such as "access
  arbitration" or "root recovery"), which the goals and the glossary no longer use.
- `CPB/Terms.yml`: names that are not terms of the field, each
  with the established term that replaces it and the source of that term:

  ```yaml
  extends: substitution
  message: "Use the established term '%[1]s' instead of '%[2]s'."
  level: error
  ignorecase: true
  swap:
    <name, a regular expression>: <established term>   # <source, e.g. USB 2.0, 9.1.1>
  ```

  The match ignores case and takes whole words only.

Additional rules can be kept outside the repository: set `HYGIENE_EXTRA_RULES` to a
directory of Vale rule files (`*.yml`), and the check applies them together with `CPB/`.
