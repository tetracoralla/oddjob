/**
 * DeepSeek Harness (dsh) bundled skill provider for Oddjob.
 * Registers `skills/oddjob/SKILL.md` on `ctx.skills` with zero runtime dependencies.
 */

import { readFile } from 'node:fs/promises'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const BUNDLED_SKILL_RANK = 600
const PROVIDER_NAME = 'oddjob'
const SKILL_FILE_URL = new URL('../skills/oddjob/SKILL.md', import.meta.url)
const RESOURCE_BASE = {
  kind: 'directory',
  path: fileURLToPath(new URL('../skills/oddjob/', import.meta.url)),
}
const INVOCATION = { modelInvocable: true, userInvocable: true }

function parseSkillDocument(raw) {
  const match = raw.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/)
  if (!match) {
    return { description: 'Cross-shell macOS coding agent CLI supervisor with zero-polling flock barriers.', body: raw.trimStart() }
  }
  const frontmatter = match[1]
  const body = match[2].trimStart()
  const descMatch = frontmatter.match(/^description:\s*(?:"([^"]*)"|'([^']*)'|(.+))$/m)
  const description = (descMatch?.[1] ?? descMatch?.[2] ?? descMatch?.[3] ?? '').trim()
  return {
    description: description || 'Cross-shell macOS coding agent CLI supervisor with zero-polling flock barriers.',
    body,
  }
}

const initial = parseSkillDocument(readFileSync(SKILL_FILE_URL, 'utf8'))

const CANDIDATE = {
  name: 'oddjob',
  description: initial.description,
  invocation: INVOCATION,
  provider: PROVIDER_NAME,
  source: 'bundled',
  resourceBase: RESOURCE_BASE,
  rank: BUNDLED_SKILL_RANK,
  locator: SKILL_FILE_URL,
}

const provider = {
  name: PROVIDER_NAME,
  list: () => Promise.resolve([CANDIDATE]),
  async get() {
    const raw = await readFile(SKILL_FILE_URL, 'utf8')
    const parsed = parseSkillDocument(raw)
    return {
      name: CANDIDATE.name,
      description: parsed.description,
      invocation: CANDIDATE.invocation,
      provider: CANDIDATE.provider,
      source: CANDIDATE.source,
      resourceBase: RESOURCE_BASE,
      content: parsed.body,
    }
  },
}

export const name = 'oddjob'
export const inject = ['skills']

export function apply(ctx) {
  ctx.skills.registerProvider(() => provider)
}
