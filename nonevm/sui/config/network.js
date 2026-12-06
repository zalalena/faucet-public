module.exports = {
  sui: {
    enable: 1,

    name: "SUI Testnet",
    reportName: "SUI",
    slug: "sui",
    publicPath: "/sui",

    // Sui's JSON-RPC API has been retired. These must be gRPC endpoints.
    rpc: process.env.SUI_GRPC_URL || "https://fullnode.testnet.sui.io:443",

    fallbackRpc: [
      process.env.SUI_GRPC_FALLBACK_URL,
      "https://sui-testnet-grpc.publicnode.com:443"
    ],

    symbol: "SUI",
    explorer: "https://suiscan.xyz/testnet",
    amount: "0.05"
  }
}
