module.exports = {

  // 1. Ethereum Sepolia
  sepolia: {
    name: "Ethereum Sepolia",
    reportName: "Sepolia",
    slug: "sepolia",
    chainId: 11155111,
    rpc: "",
    fallbackRpc: [
      "",
      "",
      "https://rpc.sepolia.org",
      "https://1rpc.io/sepolia",
      "https://ethereum-sepolia.blockpi.network/v1/rpc/public"
    ],
    symbol: "ETH",
    explorer: "https://sepolia.etherscan.io",
  },

  // 2. BNB Smart Chain Testnet
  bsc: {
    name: "BNB Smart Chain Testnet",
    reportName: "BSC",
    slug: "bsc",
    chainId: 97,
    rpc: "",
    fallbackRpc: [
      "",
      "",
      "https://data-seed-prebsc-1-s1.bnbchain.org:8545",
      "https://bsc-testnet-rpc.publicnode.com",
      "https://bsc-testnet.public.blastapi.io",
      "https://endpoints.omniatech.io/v1/bsc/testnet/public"
    ],
    symbol: "tBNB",
    explorer: "https://testnet.bscscan.com",
  },

  // 3. opBNB Testnet
  opbnb: {
    name: "opBNB Testnet",
    reportName: "opBNB",
    slug: "opbnb",
    chainId: 5611,
    rpc: "",
    fallbackRpc: [
      "",
      "",
      "https://opbnb-testnet-rpc.bnbchain.org",
      "https://opbnb-testnet.publicnode.com",
      "https://opbnb-testnet.drpc.org"
    ],
    symbol: "tBNB",
    explorer: "https://testnet.opbnbscan.com",
  },

  // 4. Base Sepolia
  base: {
    name: "Base Sepolia",
    reportName: "Base",
    slug: "base",
    chainId: 84532,
    rpc: "",
    fallbackRpc: [
      "",
      "",
      "",
      "https://sepolia.base.org",
      "https://base-sepolia-rpc.publicnode.com",
      "https://base-sepolia.blockpi.network/v1/rpc/public"
    ],
    symbol: "ETH",
    explorer: "https://sepolia.basescan.org",
  },

  // 5. Arbitrum Sepolia
  arbitrum: {
    name: "Arbitrum Sepolia",
    reportName: "Arbitrum",
    slug: "arbitrum",
    chainId: 421614,
    rpc: "",
    fallbackRpc: [
      "",
      "",
      "https://arbitrum-sepolia-rpc.publicnode.com",
      "https://sepolia-rollup.arbitrum.io/rpc",
      "https://arbitrum-sepolia.blockpi.network/v1/rpc/public"
    ],
    symbol: "ETH",
    explorer: "https://sepolia.arbiscan.io",
  },

  // 6. Avalanche Fuji
  avalanche: {
    name: "Avalanche Fuji",
    reportName: "Avalanche",
    slug: "avalanche",
    chainId: 43113,
    rpc: "",
    fallbackRpc: [
      "",
      "",
      "https://api.avax-test.network/ext/bc/C/rpc",
      "https://avalanche-fuji-c-chain-rpc.publicnode.com",
      "https://ava-testnet.public.blastapi.io/ext/bc/C/rpc"
    ],
    symbol: "AVAX",
    explorer: "https://testnet.snowtrace.io",
  },

  // 7. Lens Chain Testnet
  lenscan: {
    name: "Lens Chain Testnet",
    reportName: "Lenscan",
    slug: "lenscan",
    chainId: 37111,
    rpc: "",
    fallbackRpc: [
      "",
      "https://rpc.testnet.lens.xyz"
    ],
    symbol: "GRASS",
    explorer: "https://explorer.testnet.lens.xyz",
  },

  // 8. Optimism Sepolia
  optimism: {
    name: "Optimism Sepolia",
    reportName: "Optimism",
    slug: "optimism",
    chainId: 11155420,
    rpc: "",
    fallbackRpc: [
      "",
      "",
      "https://optimism-sepolia-rpc.publicnode.com",
      "https://sepolia.optimism.io",
      "https://optimism-sepolia.blockpi.network/v1/rpc/public"
    ],
    symbol: "ETH",
    explorer: "https://sepolia-optimism.etherscan.io",
  },

  // 9. Polygon Amoy
  polygon: {
    name: "Polygon Amoy",
    reportName: "Polygon",
    slug: "polygon",
    chainId: 80002,
    rpc: "",
    fallbackRpc: [
      "",
      "",
      "",
      "https://rpc-amoy.polygon.technology",
      "https://polygon-amoy-bor-rpc.publicnode.com",
      "https://polygon-amoy.drpc.org"
    ],
    symbol: "POL",
    explorer: "https://amoy.polygonscan.com",
  },

  // 10. HyperEVM Testnet
  hyperliquid: {
    name: "HyperEVM Testnet",
    reportName: "Hyperliquid",
    slug: "hyperliquid",
    chainId: 998,
    rpc: "",
    fallbackRpc: [
      "",
      "",
      "https://rpc.hyperliquid-testnet.xyz/evm",
      "https://hyperevm-testnet.gateway.tatum.io"
    ],
    symbol: "HYPE",
    explorer: "https://testnet.hyperevm-explorer.xyz",
  },

  // 11. ZKsync Era Sepolia Testnet
  zksync: {
    name: "ZKsync Era Sepolia Testnet",
    reportName: "ZKsync",
    slug: "zksync",
    chainId: 300,
    rpc: "",
    fallbackRpc: [
      "",
      "",
      "https://sepolia.era.zksync.dev",
      "https://zksync-sepolia.drpc.org",
      "https://zksync-testnet.drpc.org"
    ],
    symbol: "ETH",
    explorer: "https://sepolia.explorer.zksync.io",
  },

  // 12. Celo Sepolia
  celo: {
    name: "Celo Sepolia",
    reportName: "Celo",
    slug: "celo",
    chainId: 11142220,
    rpc: "",
    fallbackRpc: [
      "",
      "",
      "https://forno.celo-sepolia.celo-testnet.org",
      "https://rpc.ankr.com/celo_sepolia",
      "https://celo-sepolia.drpc.org",
      "https://celo-sepolia.gateway.tatum.io"
    ],
    symbol: "CELO",
    explorer: "https://celo-sepolia.blockscout.com",
  },

  // 13. Berachain Bepolia
  berachain: {
    name: "Berachain Bepolia",
    reportName: "Berachain",
    slug: "berachain",
    chainId: 80069,
    rpc: "",
    fallbackRpc: [
      "https://bepolia.rpc.berachain.com",
      "https://berachain-bepolia.blockpi.network/v1/rpc/public"
    ],
    symbol: "BERA",
    explorer: "https://testnet.berascan.com",
  },

  // 14. Monad Testnet
  monad: {
    name: "Monad Testnet",
    reportName: "Monad",
    slug: "monad",
    chainId: 10143,
    rpc: "",
    fallbackRpc: [
      "",
      "",
      "https://testnet-rpc.monad.xyz"
    ],
    symbol: "MON",
    explorer: "https://testnet.monadexplorer.com",
  },

  // 15. Soneium Minato
  soneium: {
    name: "Soneium Minato",
    reportName: "Soneium",
    slug: "soneium",
    chainId: 1946,
    rpc: "",
    fallbackRpc: [
      "",
      "https://rpc.minato.soneium.org",
      "https://soneium-minato.rpc.cedex.io"
    ],
    symbol: "ETH",
    explorer: "https://explorer-testnet.soneium.org",
  },

  // 16. MegaETH Testnet
  megaeth: {
    name: "MegaETH Testnet",
    reportName: "MegaETH",
    slug: "megaeth",
    chainId: 6343,
    rpc: "",
    fallbackRpc: [
      "",
      "https://carrot.megaeth.com/rpc"
    ],
    symbol: "ETH",
    explorer: "https://testnet-mega.etherscan.io",
  },

  // 17. Robinhood Chain Testnet
  robinhood: {
    name: "Robinhood Chain Testnet",
    reportName: "Robinhood",
    slug: "robinhood",
    chainId: 46630,
    rpc: "",
    fallbackRpc: [
      "",
      "https://rpc.testnet.chain.robinhood.com"
    ],
    symbol: "ETH",
    explorer: "https://explorer.testnet.chain.robinhood.com",
  },

  // 18. 0G Galileo Testnet
  "0g-galileo": {
    name: "0G Galileo Testnet",
    reportName: "0G Galileo",
    slug: "0g-galileo",
    chainId: 16602,
    rpc: "https://distinguished-nameless-sponge.0g-galileo.quiknode.pro/a1c55749045f7d5a79efbd3604237cf1fb4b4e30",
    fallbackRpc: [
      "",
      "https://evmrpc-testnet.0g.ai"
    ],
    symbol: "0G",
    explorer: "https://chainscan-galileo.0g.ai",
  },

  // 19. Pharos Testnet
  pharos: {
    name: "Pharos Testnet",
    reportName: "Pharos",
    slug: "pharos",
    chainId: 688689,
    rpc: "",
    fallbackRpc: [
      "https://atlantic.dplabs-internal.com"
    ],
    symbol: "PHRS",
    explorer: "https://pharos-testnet.socialscan.io",
  },

  // 20. Humanity Testnet
  humanity: {
    name: "Humanity Testnet",
    reportName: "Humanity",
    slug: "humanity",
    chainId: 7080969,
    rpc: "https://humanity-testnet.g.alchemy.com/public",
    fallbackRpc: [],
    symbol: "tHP",
    explorer: "https://explorer.humanity.org/testnet/overview",
  },

  // 21. Somnia Shannon Testnet
  somnia: {
    name: "Somnia Shannon Testnet",
    reportName: "Somnia",
    slug: "somnia",
    chainId: 50312,
    rpc: "https://dream-rpc.somnia.network",
    fallbackRpc: [
      "https://rpc.ankr.com/somnia_testnet",
      "https://somnia-testnet.publicnode.com"
    ],
    symbol: "STT",
    explorer: "https://shannon-explorer.somnia.network",
  },

  // 22. Gensyn Testnet
  gensyn: {
    name: "Gensyn Testnet",
    reportName: "Gensyn",
    slug: "gensyn",
    chainId: 685685,
    rpc: "https://gensyn-testnet.g.alchemy.com/public",
    fallbackRpc: [],
    symbol: "ETH",
    explorer: "https://gensyn-testnet.explorer.alchemy.com",
  },

  // 23. Fluent Testnet
  fluent: {
    name: "Fluent Testnet",
    reportName: "Fluent",
    slug: "fluent",
    chainId: 20994,
    rpc: "https://rpc.testnet.fluent.xyz",
    fallbackRpc: [],
    symbol: "ETH",
    explorer: "https://testnet.fluentscan.xyz",
  },

  // 24. Neura Testnet
  neura: {
    name: "Neura Testnet",
    reportName: "Neura",
    slug: "neura",
    chainId: 267,
    rpc: "https://testnet.rpc.neuraprotocol.io",
    fallbackRpc: [
      "https://rpc.ankr.com/neura_testnet"
    ],
    symbol: "ANKR",
    explorer: "https://testnet.explorer.neuraprotocol.io",
  },

  // 25. Ethereum Hoodi Testnet
  hoodi: {
    name: "Ethereum Hoodi Testnet",
    reportName: "Hoodi",
    slug: "hoodi",
    chainId: 560048,
    rpc: "https://ethereum-hoodi-rpc.publicnode.com",
    fallbackRpc: [
      "https://rpc.hoodi.ethpandaops.io",
      "https://hoodi.drpc.org"
    ],
    symbol: "ETH",
    explorer: "https://hoodi.etherscan.io",
  },

  // 26. HPP Sepolia
  hpp: {
    name: "HPP Sepolia",
    reportName: "HPP",
    slug: "hpp",
    chainId: 181228,
    rpc: "https://sepolia.hpp.io",
    fallbackRpc: [],
    symbol: "ETH",
    explorer: "https://sepolia-explorer.hpp.io",
  },

  // 27. T-Rex Testnet
  "t-rex": {
    name: "T-Rex Testnet",
    reportName: "T-Rex",
    slug: "t-rex",
    chainId: 1962,
    rpc: "https://testnetrpc.trex.xyz",
    fallbackRpc: [
      "https://1962.rpc.thirdweb.com"
    ],
    symbol: "ETH",
    explorer: "https://testnet.trex.xyz",
  },

  // 28. Giwa Sepolia
  giwa: {
    name: "Giwa Sepolia",
    reportName: "Giwa",
    slug: "giwa",
    chainId: 91342,
    rpc: "https://sepolia-rpc.giwa.io",
    fallbackRpc: [],
    symbol: "ETH",
    explorer: "https://sepolia-explorer.giwa.io",
  },

  // 29. Ink Sepolia
  ink: {
    name: "Ink Sepolia",
    reportName: "Ink",
    slug: "ink",
    chainId: 763373,
    rpc: "",
    fallbackRpc: [
      "",
      "https://rpc-gel-sepolia.inkonchain.com",
      "https://rpc-qnd-sepolia.inkonchain.com",
      "https://ink-sepolia.drpc.org"
    ],
    symbol: "ETH",
    explorer: "https://explorer-sepolia.inkonchain.com",
  },

  // 30. Unichain Sepolia
  unichain: {
    name: "Unichain Sepolia",
    reportName: "Unichain",
    slug: "unichain",
    chainId: 1301,
    rpc: "",
    fallbackRpc: [
      "",
      "",
      "https://sepolia.unichain.org"
    ],
    symbol: "ETH",
    explorer: "https://sepolia.uniscan.xyz",
  },

  // 31. World Chain Sepolia
  worldchain: {
    name: "World Chain Sepolia",
    reportName: "World Chain",
    slug: "worldchain",
    chainId: 4801,
    rpc: "",
    fallbackRpc: [
      "",
      "https://worldchain-sepolia-rpc.publicnode.com"
    ],
    symbol: "ETH",
    explorer: "https://sepolia.worldscan.org",
  },

  // 32. Linea Sepolia
  linea: {
    name: "Linea Sepolia",
    reportName: "Linea",
    slug: "linea",
    chainId: 59141,
    rpc: "",
    fallbackRpc: [
      "",
      "",
      "https://rpc.sepolia.linea.build",
      "https://linea-sepolia-rpc.publicnode.com"
    ],
    symbol: "ETH",
    explorer: "https://sepolia.lineascan.build",
  },

  // 33. Kite AI Testnet
  kiteai: {
    name: "Kite AI Testnet",
    reportName: "Kite AI",
    slug: "kiteai",
    chainId: 2368,
    rpc: "https://rpc-testnet.gokite.ai/",
    fallbackRpc: [],
    symbol: "KITE",
    explorer: "https://testnet.kitescan.ai/",
  },

  // 34. OPN Testnet
  opn: {
    name: "OPN Testnet",
    reportName: "OPN",
    slug: "opn",
    chainId: 984,
    rpc: "https://testnet-rpc.iopn.tech",
    fallbackRpc: [],
    symbol: "OPN",
    explorer: "https://testnet.iopn.tech",
  },

  // 35. Sei Testnet
  sei: {
    name: "Sei Testnet",
    reportName: "Sei",
    slug: "sei",
    chainId: 1328,
    rpc: "",
    fallbackRpc: [
      "",
      "",
      "https://evm-rpc-testnet.sei-apis.com",
      "https://sei-testnet-rpc.publicnode.com"
    ],
    symbol: "SEI",
    explorer: "https://seitrace.com/?chain=sei-testnet",
  },

  // 36. Mantle Sepolia Testnet
  mantle: {
    name: "Mantle Sepolia Testnet",
    reportName: "Mantle",
    slug: "mantle",
    chainId: 5003,
    rpc: "",
    fallbackRpc: [
      "",
      "",
      "https://rpc.sepolia.mantle.xyz",
      "https://mantle-sepolia.drpc.org",
      "https://rpc.ankr.com/mantle_sepolia"
    ],
    symbol: "MNT",
    explorer: "https://sepolia.mantlescan.xyz",
  },

  // 37. Plasma Testnet
  plasma: {
    name: "Plasma Testnet",
    reportName: "Plasma",
    slug: "plasma",
    chainId: 9746,
    rpc: "",
    fallbackRpc: [
      "",
      "https://testnet-rpc.plasma.to"
    ],
    symbol: "XPL",
    explorer: "https://testnet.plasmascan.to",
  },

  // 38. X Layer Testnet
  xlayer: {
    name: "X Layer Testnet",
    reportName: "X Layer",
    slug: "xlayer",
    chainId: 1952,
    rpc: "",
    fallbackRpc: [
      "",
      "https://testrpc.xlayer.tech/terigon",
      "https://xlayertestrpc.okx.com/terigon"
    ],
    symbol: "OKB",
    explorer: "https://www.okx.com/web3/explorer/xlayer-test",
  },

  // 39. ZetaChain Testnet
  zetachain: {
    name: "ZetaChain Testnet",
    reportName: "ZetaChain",
    slug: "zetachain",
    chainId: 7001,
    rpc: "",
    fallbackRpc: [
      "",
      "https://zetachain-athens-evm.blockpi.network/v1/rpc/public",
      "https://zetachain-testnet-evm.public.blastapi.io",
      "https://rpc.ankr.com/zetachain_evm_testnet"
    ],
    symbol: "ZETA",
    explorer: "https://athens.explorer.zetachain.com",
  },

  // 40. Telos Testnet
  telos: {
    name: "Telos Testnet",
    reportName: "Telos",
    slug: "telos",
    chainId: 41,
    rpc: "https://rpc.testnet.telos.net",
    fallbackRpc: [],
    symbol: "TLOS",
    explorer: "https://testnet.teloscan.io",
  },

  // 41. Morph Hoodi Testnet
  morph: {
    name: "Morph Hoodi Testnet",
    reportName: "Morph",
    slug: "morph",
    chainId: 2910,
    rpc: "",
    fallbackRpc: [
      "https://rpc-hoodi-bgw.morph.network"
    ],
    symbol: "ETH",
    explorer: "https://explorer-hoodi.morph.network",
  },

  // 42. Sonic Testnet
  sonic: {
    name: "Sonic Testnet",
    reportName: "Sonic",
    slug: "sonic",
    chainId: 14601,
    rpc: "",
    fallbackRpc: [
      "",
      "https://rpc.testnet.soniclabs.com"
    ],
    symbol: "S",
    explorer: "https://testnet.sonicscan.org",
  },

  // 43. Cronos Testnet
  cronos: {
    name: "Cronos Testnet",
    reportName: "Cronos",
    slug: "cronos",
    chainId: 338,
    rpc: "",
    fallbackRpc: [
      "https://evm-t3.cronos.org"
    ],
    symbol: "TCRO",
    explorer: "https://explorer.cronos.org/testnet",
  },

  // 44. Rise Testnet
  rise: {
    name: "Rise Testnet",
    reportName: "Rise",
    slug: "rise",
    chainId: 11155931,
    rpc: "",
    fallbackRpc: [
      "https://testnet.riselabs.xyz",
      "https://rise-testnet.drpc.org",
      "https://11155931.rpc.thirdweb.com"
    ],
    symbol: "ETH",
    explorer: "https://explorer.testnet.riselabs.xyz",
  },

  // 45. Irys Testnet
  irys: {
    name: "Irys Testnet",
    reportName: "Irys",
    slug: "irys",
    chainId: 1270,
    rpc: "https://testnet-rpc.irys.xyz/v1/execution-rpc",
    fallbackRpc: [],
    symbol: "IRYS",
    explorer: "https://testnet-explorer.irys.xyz",
  },

  // 46. Citrea Testnet
  citrea: {
    name: "Citrea Testnet",
    reportName: "Citrea",
    slug: "citrea",
    chainId: 5115,
    rpc: "",
    fallbackRpc: [
      "https://rpc.testnet.citrea.xyz"
    ],
    symbol: "cBTC",
    explorer: "https://explorer.testnet.citrea.xyz",
  },

  // 47. Story Aeneid Testnet
  story: {
    name: "Story Aeneid Testnet",
    reportName: "Story",
    slug: "story",
    chainId: 1315,
    rpc: "https://aeneid.storyrpc.io",
    fallbackRpc: [
      "https://story-aeneid.drpc.org"
    ],
    symbol: "IP",
    explorer: "https://aeneid.storyscan.io",
  },

  // 48. XRPL EVM Sidechain Testnet
  "xrpl-evm": {
    name: "XRPL EVM Testnet",
    reportName: "XRPL EVM",
    slug: "xrpl-evm",
    chainId: 1449000,
    rpc: "https://rpc.testnet.xrplevm.org",
    fallbackRpc: [],
    symbol: "XRP",
    explorer: "https://explorer.testnet.xrplevm.org",
  },

  // 49. Plume Testnet
  plume: {
    name: "Plume Testnet",
    reportName: "Plume",
    slug: "plume",
    chainId: 98867,
    rpc: "",
    fallbackRpc: [
      "https://testnet-rpc.plume.org"
    ],
    symbol: "PLUME",
    explorer: "https://testnet-explorer.plume.org",
  },

  // 50. Shardeum Testnet
  shardeum: {
    name: "Shardeum Testnet",
    reportName: "Shardeum",
    slug: "shardeum",
    chainId: 8119,
    rpc: "https://api-mezame.shardeum.org",
    fallbackRpc: [],
    symbol: "SHM",
    explorer: "https://explorer-mezame.shardeum.org",
  },

  // 51. Autheo Testnet
  autheo: {
    name: "Autheo Testnet",
    reportName: "Autheo",
    slug: "autheo",
    chainId: 21270,
    rpc: "https://rpc.testnet.autheo.com",
    fallbackRpc: [],
    symbol: "THEO",
    explorer: "https://evm-explorer.testnet.autheo.com",
  },

  // 52. QDay Testnet
  qday: {
    name: "QDay Testnet",
    reportName: "QDay",
    slug: "qday",
    chainId: 44005,
    rpc: "https://rpc-test.qday.info",
    fallbackRpc: [],
    symbol: "tQDAY",
    explorer: "https://explorer-test.qday.info",
  },

  // 53. Zenith EVM Testnet
  zenith: {
    name: "Zenith EVM Testnet",
    reportName: "Zenith",
    slug: "zenith",
    chainId: 936485,
    rpc: "https://rpc.testnet.zenith.network",
    fallbackRpc: [],
    symbol: "ZTH",
    explorer: "https://explorer.testnet.zenith.network",
  },

  // 54. Flow EVM Testnet
  flow: {
    name: "Flow EVM Testnet",
    reportName: "Flow",
    slug: "flow",
    chainId: 545,
    rpc: "",
    fallbackRpc: [
      "https://testnet.evm.nodes.onflow.org"
    ],
    symbol: "FLOW",
    explorer: "https://evm-testnet.flowscan.io",
  },

  // 55. Gnosis Chiado Testnet
  gnosis: {
    name: "Gnosis Chiado Testnet",
    reportName: "Gnosis",
    slug: "gnosis",
    chainId: 10200,
    rpc: "https://rpc.chiadochain.net",
    fallbackRpc: [
      "https://chiado-rpc.publicnode.com",
      "https://gnosis-chiado.drpc.org"
    ],
    symbol: "xDAI",
    explorer: "https://gnosis-chiado.blockscout.com",
  },

  // 56. Kaia Kairos Testnet
  kaia: {
    name: "Kaia Kairos Testnet",
    reportName: "Kaia",
    slug: "kaia",
    chainId: 1001,
    rpc: "https://public-en-kairos.node.kaia.io",
    fallbackRpc: [
      "https://kaia-testnet.drpc.org",
      "https://rpc.ankr.com/kaia_testnet"
    ],
    symbol: "KAIA",
    explorer: "https://kairos.kaiascan.io",
  },

  // 57. XDC Apothem Testnet
  xdc: {
    name: "XDC Apothem Testnet",
    reportName: "XDC",
    slug: "xdc",
    chainId: 51,
    rpc: "https://rpc.apothem.network",
    fallbackRpc: [
      "https://apothem.blockpi.network/v1/rpc/public",
      "https://rpc.ankr.com/xdc_testnet"
    ],
    symbol: "TXDC",
    explorer: "https://explorer.apothem.network",
  },

  // 58. Rootstock Testnet
  rootstock: {
    name: "Rootstock Testnet",
    reportName: "Rootstock",
    slug: "rootstock",
    chainId: 31,
    rpc: "https://public-node.testnet.rsk.co",
    fallbackRpc: [
      "https://rootstock-testnet.drpc.org"
    ],
    symbol: "tRBTC",
    explorer: "https://explorer.testnet.rootstock.io",
  },

  // 59. Mode Sepolia Testnet
  mode: {
    name: "Mode Sepolia Testnet",
    reportName: "Mode",
    slug: "mode",
    chainId: 919,
    rpc: "https://sepolia.mode.network",
    fallbackRpc: [
      "https://mode-testnet.drpc.org"
    ],
    symbol: "ETH",
    explorer: "https://sepolia.explorer.mode.network",
  },

  // 60. Immutable zkEVM Testnet
  immutable: {
    name: "Immutable zkEVM Testnet",
    reportName: "Immutable",
    slug: "immutable",
    chainId: 13473,
    rpc: "https://rpc.testnet.immutable.com",
    fallbackRpc: [
      "https://immutable-zkevm-testnet.drpc.org"
    ],
    symbol: "tIMX",
    explorer: "https://explorer.testnet.immutable.com",
  },

  // 61. Ronin Saigon Testnet
  ronin: {
    name: "Ronin Saigon Testnet",
    reportName: "Ronin",
    slug: "ronin",
    chainId: 202601,
    rpc: "https://saigon-testnet.roninchain.com/rpc",
    fallbackRpc: [
      "https://ronin-saigon.drpc.org"
    ],
    symbol: "RON",
    explorer: "https://saigon-explorer.roninchain.com",
  },

  // 62. Cyber Testnet
  cyber: {
    name: "Cyber Testnet",
    reportName: "Cyber",
    slug: "cyber",
    chainId: 11155756,
    rpc: "https://rpc.testnet.cyber.co",
    fallbackRpc: [
      "https://cyber-testnet.drpc.org"
    ],
    symbol: "CYBER",
    explorer: "https://testnet.cyberscan.co",
  },

  // 63. Metal Testnet
  metal: {
    name: "Metal Testnet",
    reportName: "Metal",
    slug: "metal",
    chainId: 1740,
    rpc: "https://rpc.testnet.metall2.com",
    fallbackRpc: [],
    symbol: "ETH",
    explorer: "https://testnet.explorer.metall2.com",
  },

  // 64. QMS Testnet
  qms: {
    name: "QMS Testnet",
    reportName: "QMS",
    slug: "qms",
    chainId: 19480,
    rpc: "https://rpc.testnet.qms.finance",
    fallbackRpc: [],
    symbol: "QMS",
    explorer: "https://testnet.qmsscan.io",
  },

  // 65. Lightchain AI Testnet
  lightchain: {
    name: "Lightchain AI Testnet",
    reportName: "Lightchain",
    slug: "lightchain",
    chainId: 6811,
    rpc: "https://rpc.lightchain.ai",
    fallbackRpc: [],
    symbol: "LCAI",
    explorer: "https://testnet.lightscan.app",
  },

  // 66. Flare Testnet (Coston2)
  flare: {
    name: "Flare Testnet Coston2",
    reportName: "Flare",
    slug: "flare",
    chainId: 114,
    rpc: "https://coston2-api.flare.network/ext/bc/C/rpc",
    fallbackRpc: [
      "https://flare-coston2.drpc.org"
    ],
    symbol: "C2FLR",
    explorer: "https://coston2-explorer.flare.network",
  },

  // 67. Kava Testnet
  kava: {
    name: "Kava Testnet",
    reportName: "Kava",
    slug: "kava",
    chainId: 2221,
    rpc: "https://evm.testnet.kava.io",
    fallbackRpc: [
      "https://kava-testnet.drpc.org"
    ],
    symbol: "KAVA",
    explorer: "https://testnet.kavascan.com",
  },

  // 68. Stable Testnet
  stable: {
    name: "Stable Testnet",
    reportName: "Stable",
    slug: "stable",
    chainId: 2201,
    rpc: "https://rpc.testnet.stable.xyz",
    fallbackRpc: [],
    symbol: "USDT0",
    explorer: "https://testnet.stablescan.xyz",
  },

  // 69. Galactica Testnet
  galactica: {
    name: "Galactica Testnet",
    reportName: "Galactica",
    slug: "galactica",
    chainId: 9330,
    rpc: "https://evm.testnet.galactica.com",
    fallbackRpc: [],
    symbol: "GNET",
    explorer: "https://explorer-reticulum.galactica.com",
  },

  // 70. Arc Testnet
  arc: {
    name: "Arc Testnet",
    reportName: "Arc",
    slug: "arc",
    chainId: 5042002,
    rpc: "https://rpc.testnet.arc.io",
    fallbackRpc: [],
    symbol: "USDC",
    explorer: "https://testnet.arc-scan.org",
  },

  // 71. Chiliz Spicy Testnet
  chiliz: {
    name: "Chiliz Spicy Testnet",
    reportName: "Chiliz",
    slug: "chiliz",
    chainId: 88882,
    rpc: "https://spicy-rpc.chiliz.com/",
    fallbackRpc: [],
    symbol: "CHZ",
    explorer: "https://spicy-explorer.chiliz.com",
  },

  // 72. Fraxtal Testnet
  fraxtal: {
    name: "Fraxtal Testnet",
    reportName: "Fraxtal",
    slug: "fraxtal",
    chainId: 2523,
    rpc: "https://rpc.testnet.frax.com",
    fallbackRpc: [],
    symbol: "FRAX",
    explorer: "https://hoodi.fraxscan.com",
  },

  // 73. Gravity Testnet Longevity
  gravity: {
    name: "Gravity Testnet Longevity",
    reportName: "Gravity",
    slug: "gravity",
    chainId: 7771625,
    rpc: "https://testnet-rpc.gravity.xyz/",
    fallbackRpc: [
      "https://rpc-testnet.gravity.xyz"
    ],
    symbol: "G",
    explorer: "https://explorer-sepolia.gravity.xyz",
  },

  // 74. Jovay Sepolia Testnet
  jovay: {
    name: "Jovay Sepolia Testnet",
    reportName: "Jovay",
    slug: "jovay",
    chainId: 2019775,
    rpc: "https://api.zan.top/public/jovay-testnet",
    fallbackRpc: [],
    symbol: "ETH",
    explorer: "https://sepolia-explorer.jovay.io",
  },

  // 75. Conflux eSpace Testnet
  conflux: {
    name: "Conflux eSpace Testnet",
    reportName: "Conflux",
    slug: "conflux",
    chainId: 71,
    rpc: "https://evmtestnet.confluxrpc.com",
    fallbackRpc: [],
    symbol: "CFX",
    explorer: "https://evmtestnet.confluxscan.net",
  },

  // 76. Aurora Testnet
  aurora: {
    name: "Aurora Testnet",
    reportName: "Aurora",
    slug: "aurora",
    chainId: 1313161555,
    rpc: "https://testnet.aurora.dev",
    fallbackRpc: [],
    symbol: "ETH",
    explorer: "https://testnet.aurorascan.dev",
  },

  // 77. Sahara AI Testnet
  sahara: {
    name: "Sahara AI Testnet",
    reportName: "Sahara",
    slug: "sahara",
    chainId: 313313,
    rpc: "https://testnet.saharalabs.ai",
    fallbackRpc: [],
    symbol: "SAHARA",
    explorer: "https://testnet-explorer.saharalabs.ai",
  },

  // 78. Seismic Testnet
  seismic: {
    name: "Seismic Testnet",
    reportName: "Seismic",
    slug: "seismic",
    chainId: 5124,
    rpc: "https://rpc.testnet.seismic.network",
    fallbackRpc: [],
    symbol: "SUSDC",
    explorer: "https://seismic-testnet.socialscan.io",
  },

  // 79. Rayls Testnet
  rayls: {
    name: "Rayls Testnet",
    reportName: "Rayls",
    slug: "rayls",
    chainId: 7295799,
    rpc: "https://testnet-rpc.rayls.com/",
    fallbackRpc: [],
    symbol: "USDr",
    explorer: "https://testnet-explorer.rayls.com/",
  },

  // 80. Abstract Testnet
  abstract: {
    name: "Abstract Testnet",
    reportName: "Abstract",
    slug: "abstract",
    chainId: 11124,
    rpc: "https://api.testnet.abs.xyz",
    fallbackRpc: [
      "https://11124.rpc.thirdweb.com"
    ],
    symbol: "ETH",
    explorer: "https://sepolia.abscan.org",
  },

  // 81. CrossFi Testnet
  crossfi: {
    name: "CrossFi Testnet",
    reportName: "CrossFi",
    slug: "crossfi",
    chainId: 4157,
    rpc: "",
    fallbackRpc: [
      "https://rpc.testnet.ms"
    ],
    symbol: "XFI",
    explorer: "https://test.xfiscan.com",
  },

  // 82. Shape Sepolia
  shape: {
    name: "Shape Sepolia",
    reportName: "Shape",
    slug: "shape",
    chainId: 11011,
    rpc: "https://sepolia.shape.network",
    fallbackRpc: [],
    symbol: "ETH",
    explorer: "https://sepolia.shapescan.xyz",
  },

  // 83. Metis Sepolia Testnet
  metis: {
    name: "Metis Sepolia Testnet",
    reportName: "Metis Sepolia",
    slug: "metis",
    chainId: 59902,
    rpc: "https://sepolia.metisdevops.link",
    fallbackRpc: [
      "https://metis-sepolia-rpc.publicnode.com"
    ],
    symbol: "sMETIS",
    explorer: "https://sepolia-explorer.metisdevops.link",
  },

  // 84. Elysium Testnet
  elysium: {
    name: "Elysium Testnet",
    reportName: "Elysium",
    slug: "elysium",
    chainId: 99801,
    rpc: "https://testnet-rpc.elysium.kinetiq.xyz",
    fallbackRpc: [],
    symbol: "HYPE",
    explorer: "https://elysium.kinetiq.xyz/testnet-explorer",
  },

  // 85. Zora Sepolia Testnet
  zora: {
    name: "Zora Sepolia Testnet",
    reportName: "Zora Sepolia",
    slug: "zora",
    chainId: 999999999,
    rpc: "https://sepolia.rpc.zora.energy",
    fallbackRpc: [
      "https://999999999.rpc.thirdweb.com"
    ],
    symbol: "ETH",
    explorer: "https://sepolia.explorer.zora.energy",
  }

};
