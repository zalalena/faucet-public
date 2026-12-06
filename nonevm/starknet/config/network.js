// Starknet's native STRK ERC-20 on Sepolia. This Cairo contract exposes
// `balance_of` and `transfer` with a u256 amount.
const STRK_TOKEN_ADDRESS = "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d"

module.exports = {
  starknet: {
    enable: 1,

    name: "Starknet Sepolia",
    reportName: "Starknet",
    slug: "starknet",
    publicPath: "/starknet",
    chainId: "SN_SEPOLIA",

    rpc: "",

    fallbackRpc: [
      "https://starknet-sepolia-rpc.publicnode.com/"
    ],

    tokenAddress: STRK_TOKEN_ADDRESS,
    symbol: "STRK",
    decimals: 18,
    explorer: "https://sepolia.voyager.online",
    amount: "1"
  }
}
