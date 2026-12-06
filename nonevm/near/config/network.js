module.exports = {
  near: {
    enable: 1,

    name: "NEAR Testnet",
    reportName: "NEAR",
    slug: "near",
    publicPath: "/near",
    networkId: "testnet",

    rpc: "https://rpc.testnet.near.org",

    fallbackRpc: [
      "https://test.rpc.fastnear.com"
    ],

    symbol: "NEAR",
    explorer: "https://testnet.nearblocks.io",
    amount: "0.005"
  }
}
