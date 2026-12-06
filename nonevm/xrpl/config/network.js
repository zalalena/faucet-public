module.exports = {
  xrpl: {
    enable: 1,

    name: "XRPL Testnet",
    reportName: "XRPL",
    slug: "xrpl",
    publicPath: "/xrpl",

    rpc: "wss://s.altnet.rippletest.net:51233",

    fallbackRpc: [
      "wss://testnet.xrpl-labs.com/"
    ],

    symbol: "XRP",
    explorer: "https://testnet.xrpl.org",
    cluster: "testnet",
    amount: "1"
  }
}
