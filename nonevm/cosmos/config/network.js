module.exports = {
  cosmos: {
    enable: 0,

    name: "Cosmos Hub Testnet",
    reportName: "COSMOS HUB TESTNET",
    slug: "cosmos-hub-testnet",
    publicPath: "/cosmos",
    chainId: "provider",
    prefix: "cosmos",
    denom: "uatom",
    decimals: 6,
    gasPrice: "0.01uatom",

    rpc: "https://cosmos-testnet-rpc.itrocket.net",

    fallbackRpc: [
      "https://rpc.provider-sentry-01.hub-testnet.polypore.xyz",
      "https://cosmos.rpc.testnet.cumulo.me"
    ],

    symbol: "ATOM",
    explorer: "https://www.mintscan.io/ics-testnet-provider",
    amount: "0.1"
  }
}
