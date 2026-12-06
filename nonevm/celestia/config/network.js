module.exports = {
  celestia: {
    enable: 1,

    name: "Celestia Mocha Testnet",
    reportName: "CELESTIA MOCHA",
    slug: "celestia-mocha",
    publicPath: "/celestia",
    chainId: "mocha-5",
    prefix: "celestia",
    denom: "utia",
    decimals: 6,
    gasPrice: "0.1utia",

    rpc: "https://public-endpoint.celestia-mocha.quiknode.pro",

    fallbackRpc: [
      "https://rpc-1.testnet.celestia.nodes.guru",
      "https://rpc-2.testnet.celestia.nodes.guru",
      "https://celestia-testnet-rpc.itrocket.net:443"
    ],

    symbol: "TIA",
    explorer: "https://mocha.celenium.io",
    amount: "0.02"
  }
}
