# Release a new version

In GitHub Actions, run **Release Ruby Gem** from `master` and choose a patch, minor, or major
bump from the latest stable tag. The workflow updates `lib/uaa/version.rb`, tests and
builds the gem, and pushes the release commit and tag together. It then publishes
the gem to RubyGems and creates the GitHub release.

If a release fails, re-run all jobs on the same workflow run. If it already pushed
a tag, the rerun uses that tag and resumes publishing that version.
