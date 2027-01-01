#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Author: Damian Andres Ulanowicz
#
# set-project-name.sh - rename the public project/repository in one step.
#
# Usage: scripts/set-project-name.sh <DisplayName> [repo-slug] [github-owner]
#   DisplayName   e.g. HyperProbe (shown in README title, badges, issue templates)
#   repo-slug     e.g. HyperProbe (default: DisplayName lower-cased)
#   github-owner  GitHub user/org for badge and link URLs (default: keep current)
#
# Reads the current values from project.env, rewrites "github.com/<owner>/<slug>" URLs and the
# "<!-- project-name -->" markers in the docs/.github files listed below, then updates project.env.
# Internal identifiers (HyperProbePkg, Hp*, HyperProbe.efi) are not touched.
set -euo pipefail
# shellcheck source=lib/common.sh
. "$(dirname "$0")/lib/common.sh"

usage() { hp_usage; }
case "${1:-}" in -h|--help|"") usage; [ -n "${1:-}" ] && exit 0 || exit 2 ;; esac

# shellcheck source=../project.env
. "$HP_ROOT/project.env"
new_name="$1"
new_slug="${2:-$(printf '%s' "$new_name" | tr '[:upper:]' '[:lower:]')}"
new_owner="${3:-$GITHUB_OWNER}"
[[ "$new_slug" =~ ^[a-z0-9._-]+$ ]] || hp_die "invalid repo slug '$new_slug'"

files=(README.md CONTRIBUTING.md SECURITY.md CHANGELOG.md pyproject.toml
       .github/ISSUE_TEMPLATE/bug_report.yml .github/ISSUE_TEMPLATE/feature_request.yml
       .github/ISSUE_TEMPLATE/config.yml .github/PULL_REQUEST_TEMPLATE.md)
for f in "${files[@]}"; do
  p="$HP_ROOT/$f"
  [ -f "$p" ] || continue
  sed -i -e "s#github.com/${GITHUB_OWNER}/${REPO_SLUG}#github.com/${new_owner}/${new_slug}#g" \
         -e "s#<!-- project-name -->[^<]*<!-- /project-name -->#<!-- project-name -->${new_name}<!-- /project-name -->#g" "$p"
done
sed -i -e "s/^PROJECT_NAME=.*/PROJECT_NAME=\"${new_name}\"/" \
       -e "s/^REPO_SLUG=.*/REPO_SLUG=\"${new_slug}\"/" \
       -e "s/^GITHUB_OWNER=.*/GITHUB_OWNER=\"${new_owner}\"/" "$HP_ROOT/project.env"
hp_log "project renamed to ${new_name} (github.com/${new_owner}/${new_slug}); review with: git diff"
