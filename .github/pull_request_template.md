## Summary

<!-- What changed and why. Link the issue, for example Closes #17. -->

## Checklist

- [ ] One change per PR (see [CONTRIBUTING.md](../CONTRIBUTING.md))
- [ ] New or changed scanner rule has a **positive** and a **negative** test in `tests/test_loophole_scanner.py`
- [ ] `python -m unittest discover -s tests -v` passes
- [ ] `python scripts/loophole_scanner.py --target . --fail-on high` passes (self-scan)
- [ ] Any new GitHub Action is pinned to a full commit SHA, with the version in a comment
- [ ] No real secrets; fake keys in tests are built at runtime

## Test plan

<!-- Commands you ran, or screenshots for docs-only changes. -->
