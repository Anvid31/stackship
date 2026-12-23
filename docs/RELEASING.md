# Releasing

## One-time setup

1. **PyPI trusted publishing** — on pypi.org: *Your projects → Publishing → Add a
   pending publisher*: project `stackship-portainer` (`stackship` is taken by an
   unrelated project), owner `Anvid31`, repo `stackship`, workflow `release.yml`,
   environment `pypi`. No API token needed.
2. GitHub → *Settings → Environments* → create `pypi`.
3. GitHub → *Settings → Actions → General* → enable *Require actions to be pinned
   to a full-length commit SHA* (optional, recommended).
4. Enable immutable releases (*Settings → General → Releases*) so published tags
   can't be force-pushed.

## Every release

1. Pin third-party actions in `action.yml` and `.github/workflows/*` to full
   commit SHAs (keep the tag as a comment: `uses: actions/setup-python@<sha> # v5`).
2. Check the pinned scanner images in `src/stackship/security.py`
   (`trivy_image`, `zap_image`): bump to a current, verified release on purpose.
3. Update `__version__` in `src/stackship/__init__.py`, the `version` in
   `.claude-plugin/plugin.json`, and move *Unreleased* to the new version in
   `CHANGELOG.md`.
4. `scripts/sync-skill-refs.sh && scripts/scrub-check.sh && pytest`
5. `git tag vX.Y.Z && git push origin vX.Y.Z` — the workflow publishes to PyPI,
   creates the GitHub release (its notes start with the `CHANGELOG.md` section) and
   moves `v1`.
6. After `v1` exists: publish the action on the Marketplace (edit the release →
   *Publish this Action to the GitHub Marketplace*).
