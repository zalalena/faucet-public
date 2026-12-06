const fs = require("fs")
const path = require("path")
const networks = require("../../evm/config/networks")

const SITE_URL = "https://faucet.zalalena.com"
const HOME_DIR = path.join(__dirname, "..")
const PROJECT_DIR = path.join(HOME_DIR, "..")
const PUBLIC_DIR = path.join(HOME_DIR, "public")
const PAGES_DIR = path.join(HOME_DIR, "views", "pages")
const FAUCET_DIR = path.join(PROJECT_DIR, "evm", "views", "faucet")

const pageDefaults = {
  "/": { changefreq: "daily", priority: "1.0" },
  "/guides": { changefreq: "weekly", priority: "0.7" },
  "/help-center": { changefreq: "weekly", priority: "0.7" },
  "/about-us": { changefreq: "monthly", priority: "0.5" },
  "/contact-us": { changefreq: "monthly", priority: "0.5" },
  "/donate": { changefreq: "monthly", priority: "0.4" },
  "/privacy-policy": { changefreq: "yearly", priority: "0.3" },
  "/terms-and-conditions": { changefreq: "yearly", priority: "0.3" },
  "/disclaimer": { changefreq: "yearly", priority: "0.3" }
}

const staticPages = fs.readdirSync(PAGES_DIR)
  .filter(fileName => fileName.endsWith(".html") && fileName !== "404.html")
  .map(fileName => {
    const name = path.basename(fileName, ".html")
    const pagePath = name === "index" ? "/" : `/${name}`
    const defaults = pageDefaults[pagePath] || {
      changefreq: "monthly",
      priority: "0.5"
    }

    return {
      path: pagePath,
      file: path.join(PAGES_DIR, fileName),
      changefreq: defaults.changefreq,
      priority: defaults.priority
    }
  })
  .sort((a, b) => {
    if (a.path === "/") return -1
    if (b.path === "/") return 1
    return a.path.localeCompare(b.path)
  })

function lastmod(filePath) {
  return fs.statSync(filePath).mtime.toISOString().slice(0, 10)
}

function escapeXml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\"/g, "&quot;")
    .replace(/'/g, "&apos;")
}

function urlEntry(item) {
  return [
    "  <url>",
    `    <loc>${escapeXml(SITE_URL + item.path)}</loc>`,
    `    <lastmod>${lastmod(item.file)}</lastmod>`,
    `    <changefreq>${item.changefreq}</changefreq>`,
    `    <priority>${item.priority}</priority>`,
    "  </url>"
  ].join("\n")
}

const faucetPages = Object.values(networks)
  .map(network => ({
    path: `/${network.slug}`,
    file: path.join(FAUCET_DIR, `${network.slug}.html`),
    changefreq: "daily",
    priority: "0.8"
  }))
  .filter(item => fs.existsSync(item.file))

const nonEvmPages = [
  "bitcoin",
  "solana",
  "sui",
  "aptos",
  "near",
  "celestia",
  "cosmos",
  "tron",
  "avax",
  "movement",
  "starknet",
  "cardano"
]
  .map(slug => ({
    path: `/${slug}`,
    file: path.join(PROJECT_DIR, slug, "views", "index.html"),
    changefreq: "daily",
    priority: "0.8"
  }))
  .filter(item => fs.existsSync(item.file))

const highPrioritySlugs = new Set([
  "sepolia",
  "bsc",
  "base",
  "arbitrum",
  "avalanche",
  "optimism",
  "polygon",
  "hyperliquid",
  "robinhood",
  "giwa",
  "linea"
])

for (const page of faucetPages) {
  if (highPrioritySlugs.has(page.path.slice(1))) {
    page.priority = "0.9"
  }
}

const urls = [...staticPages, ...faucetPages, ...nonEvmPages]
  .map(urlEntry)
  .join("\n")

const sitemap = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
  urls,
  "</urlset>",
  ""
].join("\n")

fs.mkdirSync(PUBLIC_DIR, { recursive: true })
fs.writeFileSync(path.join(PUBLIC_DIR, "sitemap.xml"), sitemap)

console.log(
  `Generated shared sitemap.xml with ${staticPages.length + faucetPages.length + nonEvmPages.length} URLs`
)
