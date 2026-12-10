# Preparing a Public Release

Publish only sanitized working files with fresh Git history. Do not import an older
private repository's commits, tags, or remote configuration: removed text can
remain in those Git objects.

1. Confirm that you have the rights to publish every retained file under the
   included PolyForm Noncommercial License 1.0.0. Its terms allow noncommercial
   use and disclaim warranty and liability to the extent permitted by law.
2. Search the working files for organization names, internal domains, repository
   addresses, personal data, and real secrets. Review the entire staged file list.
3. Run the test suite and report-link check.
4. Create the first commit from the reviewed files and connect this fresh repository
   to a new GitHub repository you control. Enable GitHub secret scanning and
   private vulnerability reporting where available.

Useful local checks:

```bash
python3 -m unittest discover -s scripts -p 'test_*.py' -q
python3 -m py_compile scripts/*.py
python3 scripts/check_report_links.py .
git status --short
git ls-files
```

The copy should be inspected before publication. Automated string searches can
miss information in prose, encoded values, and Git history.
