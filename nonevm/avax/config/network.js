module.exports = {
  avalanchePChain: {
    enable: 1,

    name: "Avalanche P-Chain Fuji Testnet",
    reportName: "AVALANCHE P-CHAIN FUJI",
    slug: "avalanche-pchain-fuji",
    publicPath: "/avax",
    networkId: 5,
    hrp: "fuji",
    chain: "P",
    decimals: 9,

    rpc: "https://api.avax-test.network/ext/bc/P",

    fallbackRpc: [
      "https://api.avax-test.network/ext/bc/P"
    ],

    symbol: "AVAX",
    explorer: "https://explorer-test.avax.network/p-chain",
    amount: "0.005"
  }
}
