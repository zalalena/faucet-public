module.exports = {
  aptos: {
    enable: 1,

    name: "Aptos Testnet",
    reportName: "APTOS",
    slug: "aptos",
    publicPath: "/aptos",

    rpc: "https://fullnode.testnet.aptoslabs.com/v1",

    fallbackRpc: [
      "https://aptos-testnet.public.blastapi.io/v1",
      "https://rpc.testnet.aptos.fernlabs.xyz/v1"
    ],

    symbol: "APT",
    explorer: "https://explorer.aptoslabs.com",
    amount: "0.02"
  }
}
