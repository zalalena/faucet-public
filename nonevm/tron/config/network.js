module.exports = {
  shasta: {
    enable: 1,
    name: "TRON Shasta Testnet",
    reportName: "TRON Shasta",
    slug: "shasta",
    publicPath: "/tron",
    rpc: "https://api.shasta.trongrid.io",
    fallbackRpc: [],
    symbol: "TRX",
    explorer: "https://shasta.tronscan.org",
    amount: String(process.env.TRON_SHASTA_AMOUNT || "5")
  },
  nile: {
    enable: 1,
    name: "TRON Nile Testnet",
    reportName: "TRON Nile",
    slug: "nile",
    publicPath: "/tron",
    rpc: "https://nile.trongrid.io",
    fallbackRpc: ["https://api.nileex.io"],
    symbol: "TRX",
    explorer: "https://nile.tronscan.org",
    amount: String(process.env.TRON_NILE_AMOUNT || "5")
  }
}
