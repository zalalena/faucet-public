"use strict"

const { execFileSync } = require("child_process")
const fs = require("fs")
const path = require("path")

const root = path.resolve(__dirname, "..")
const ignored = new Set(["node_modules", ".git", "pow", "data", ".pnpm-store"])
const files = []
const jsonFiles = []

function walk(directory) {
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    if (ignored.has(entry.name)) continue
    const fullPath = path.join(directory, entry.name)
    if (entry.isDirectory()) walk(fullPath)
    else if (entry.isFile() && entry.name.endsWith(".js")) files.push(fullPath)
    else if (entry.isFile() && entry.name.endsWith(".json")) jsonFiles.push(fullPath)
  }
}

walk(root)

for (const file of files) {
  execFileSync(process.execPath, ["--check", file], { stdio: "inherit" })

  const source = fs.readFileSync(file, "utf8")
  const requires = source.matchAll(/require\(\s*["']([^"']+)["']\s*\)/g)
  for (const match of requires) {
    const request = match[1]
    if (!request.startsWith(".")) continue

    const base = path.resolve(path.dirname(file), request)
    const candidates = [base, `${base}.js`, `${base}.json`, path.join(base, "index.js")]
    if (!candidates.some(candidate => fs.existsSync(candidate))) {
      throw new Error(`Unresolved local import ${request} from ${file}`)
    }
  }
}

const json = new Map()
for (const file of jsonFiles) {
  json.set(file, JSON.parse(fs.readFileSync(file, "utf8")))
}

for (const [file, manifest] of json) {
  if (path.basename(file) !== "package.json") continue

  const lockFile = path.join(path.dirname(file), "package-lock.json")
  if (!json.has(lockFile)) continue

  const lock = json.get(lockFile)
  const rootPackage = lock?.packages?.[""]
  if (!rootPackage) throw new Error(`Missing root package metadata in ${lockFile}`)

  const declared = {
    ...(manifest.dependencies || {}),
    ...(manifest.devDependencies || {})
  }
  const locked = {
    ...(rootPackage.dependencies || {}),
    ...(rootPackage.devDependencies || {})
  }

  for (const dependency of Object.keys(declared)) {
    if (!(dependency in locked)) {
      throw new Error(`${dependency} is missing from ${lockFile}`)
    }
  }
}

console.log(`Syntax and local-import checks passed for ${files.length} JavaScript files; parsed ${jsonFiles.length} JSON files and verified available npm lockfiles.`)
