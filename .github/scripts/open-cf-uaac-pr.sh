#!/usr/bin/env bash
set -euo pipefail

tag=$1
if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Expected a stable cf-uaa-lib tag, got $tag." >&2
  exit 1
fi

repo=cloudfoundry/cf-uaac
version=${tag#v}
branch="bump-cf-uaa-lib-$tag"
title="Bump cf-uaa-lib to $version"
release_url="https://github.com/cloudfoundry/cf-uaa-lib/releases/tag/$tag"

pr_url=$(gh api --method GET "repos/$repo/pulls" -f base=main \
  -f "head=${repo%/*}:$branch" -f state=open --jq '.[0].html_url // empty')
if [[ -n "$pr_url" ]]; then
  echo "cf-uaac upgrade PR already open at $pr_url" >> "$GITHUB_STEP_SUMMARY"
  exit 0
fi

checkout=$(mktemp -d)
trap 'rm -rf "$checkout"' EXIT
git clone --depth 1 --branch main "https://github.com/$repo.git" "$checkout"
cd "$checkout"

gemspec=cf-uaac.gemspec
requirement="^([[:space:]]*s\.add_runtime_dependency 'cf-uaa-lib', '~> )([0-9]+\.[0-9]+\.[0-9]+)('[[:space:]]*)$"
current=$(sed -nE "s/$requirement/\2/p" "$gemspec")
if [[ ! "$current" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Expected one cf-uaa-lib patch-line requirement in $gemspec." >&2
  exit 1
fi
if [[ "$(printf '%s\n' "$current" "$version" | sort -V | tail -n 1)" == "$current" ]]; then
  echo "cf-uaac already requires cf-uaa-lib $current or later." >> "$GITHUB_STEP_SUMMARY"
  exit 0
fi

sed -E "s/$requirement/\1$version\3/" "$gemspec" > "$gemspec.new"
mv "$gemspec.new" "$gemspec"
git diff --check

remote_branch=$(git ls-remote --heads origin "refs/heads/$branch")
if [[ -n "$remote_branch" ]]; then
  git fetch --depth 2 origin "refs/heads/$branch"
  ahead_by=$(gh api "repos/$repo/compare/main...$branch" --jq '.ahead_by')
  changed_files=$(git diff --name-only FETCH_HEAD^ FETCH_HEAD)
  git show "FETCH_HEAD^:$gemspec" | sed -E "s/$requirement/\1$version\3/" > "$checkout/expected.gemspec"
  if [[ "$ahead_by" != 1 || "$changed_files" != "$gemspec" ]] ||
    ! git show "FETCH_HEAD:$gemspec" | cmp -s "$checkout/expected.gemspec" -; then
    echo "Existing cf-uaac branch $branch differs from the proposed update." >&2
    exit 1
  fi
else
  git -c user.name='github-actions[bot]' \
    -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
    commit -am "$title"
  git -c credential.helper= -c 'credential.helper=!gh auth git-credential' \
    push origin "HEAD:refs/heads/$branch"
fi

pr_url=$(gh api --method POST "repos/$repo/pulls" -f base=main -f "head=$branch" \
  -f "title=$title" -f "body=Raise the minimum cf-uaa-lib version to [$version]($release_url)." \
  --jq '.html_url')
echo "Opened cf-uaac upgrade PR at $pr_url" >> "$GITHUB_STEP_SUMMARY"
