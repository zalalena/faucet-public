module.exports = {
  solana: {
    enable: 1,

    name: "Solana Devnet",
    reportName: "Solana",
    slug: "solana",
    publicPath: "/solana",

    rpc: "",

    fallbackRpc: [
      "",
      "https://api.devnet.solana.com",
      "https://solana-devnet-rpc.publicnode.com",
      "https://rpc.ankr.com/solana_devnet"
    ],

    symbol: "SOL",
    explorer: "https://explorer.solana.com",
    cluster: "devnet",
    amount: "0.025"
  }
}
