import type { Rule } from '../src/policy.ts'

export const uv: Rule = {
  image: 'ghcr.io/astral-sh/uv',
  repository: 'astral-sh/uv',
  workflow: '.github/workflows/publish-docker-image.yml',
  refs: ['refs/heads/main'],
  triggers: ['workflow_dispatch'],
  runners: ['github-hosted'],
}
export const authentik: Rule = {
  image: 'ghcr.io/goauthentik/dev-server',
  repository: 'goauthentik/authentik',
  workflow: '.github/workflows/ci-main.yml',
  refs: ['refs/heads/main'],
  triggers: ['push'],
  runners: ['github-hosted'],
}
export const codeServer: Rule = {
  image: 'ghcr.io/coder/code-server',
  repository: 'coder/code-server',
  workflow: '.github/workflows/release.yaml',
  refs: ['refs/heads/main', 'refs/tags/v*'],
  triggers: ['push', 'release', 'workflow_dispatch'],
  runners: ['github-hosted'],
}
export const newt: Rule = {
  image: 'ghcr.io/fosrl/newt',
  repository: 'fosrl/newt',
  workflow: '.github/workflows/cicd.yml',
  refs: ['refs/tags/*'],
  triggers: ['push'],
  runners: ['github-hosted'],
}
export const coder: Rule = {
  image: 'ghcr.io/coder/coder',
  repository: 'coder/coder',
  workflow: '.github/workflows/release.yaml',
  refs: ['refs/heads/release/*'],
  triggers: ['workflow_dispatch'],
  runners: ['self-hosted'],
}
export const evergreen: Rule = {
  image: 'ghcr.io/github-community-projects/evergreen',
  repository: 'github-community-projects/evergreen',
  workflow:
    'github-community-projects/ospo-reusable-workflows/.github/workflows/release.yaml@3e055d5fc59e62419fb3103d96fd116ddcf89c8c',
  refs: ['refs/heads/main'],
  triggers: ['pull_request_target'],
  runners: ['github-hosted'],
}
